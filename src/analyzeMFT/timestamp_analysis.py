"""Timestamp anomaly detection and conservative repair inference.

The MFT stores timestamps in two independent attributes: $STANDARD_INFORMATION
(SI) and $FILE_NAME (FN).  Repairs are deliberately kept separate from the
parsed values so that the original evidence is never overwritten.
"""

import json
from typing import Any, Dict, List, Optional, Tuple


TIMESTAMP_FIELDS: Tuple[str, ...] = ("crtime", "mtime", "atime", "ctime")
SOURCE_LABELS: Dict[str, str] = {
    "SI": "SI",
    "FN": "FN",
}
FIELD_LABELS: Dict[str, str] = {
    "crtime": "Creation Time",
    "mtime": "Modification Time",
    "atime": "Access Time",
    "ctime": "Entry Time",
}

# Each rule describes an ordering invariant for one timestamp source.
ORDER_RULES: Tuple[Tuple[str, str, str], ...] = (
    ("crtime", "mtime", "creation time must not follow modification time"),
    ("crtime", "ctime", "creation time must not follow entry-change time"),
    ("crtime", "atime", "creation time must not follow access time"),
    ("mtime", "ctime", "modification time must not follow entry-change time"),
)
CROSS_SOURCE_TOLERANCE_SECONDS = 1.0
ORDER_TOLERANCE_SECONDS = 1.0


def timestamp_label(source: str, field: str) -> str:
    """Return a stable human-readable label for a timestamp field."""
    return f"{SOURCE_LABELS.get(source, source)} {FIELD_LABELS.get(field, field)}"


def _raw_value(time_obj: Any) -> Optional[int]:
    value = getattr(time_obj, "raw_value", None)
    if value is not None:
        return value
    low = getattr(time_obj, "low", None)
    high = getattr(time_obj, "high", None)
    if low is None or high is None:
        return None
    return (int(high) << 32) | int(low)


def _time_text(time_obj: Any) -> str:
    return getattr(time_obj, "dtstr", None) or "Not defined"


def _iso_time(time_obj: Any) -> Optional[str]:
    dt = getattr(time_obj, "dt", None)
    if dt is None:
        return None
    return getattr(time_obj, "dtstr", None) or dt.isoformat()


def _is_zero(time_obj: Any) -> bool:
    return bool(getattr(time_obj, "is_zero", _raw_value(time_obj) == 0))


def _is_out_of_range(time_obj: Any) -> bool:
    explicit = getattr(time_obj, "is_out_of_range", None)
    if explicit is not None:
        return bool(explicit)
    return (not _is_zero(time_obj)) and getattr(time_obj, "dt", None) is None


def _add_anomaly(
    anomalies: Dict[Tuple[str, str], Dict[str, Any]],
    source: str,
    field: str,
    kind: str,
    time_obj: Any,
    details: str,
) -> None:
    key = (source, field)
    existing = anomalies.get(key)
    if existing is not None:
        if details and details not in existing["details"]:
            existing["details"] = f"{existing['details']}; {details}"
        return

    anomalies[key] = {
        "source": source,
        "field": field,
        "label": timestamp_label(source, field),
        "kind": kind,
        "raw_value": _raw_value(time_obj),
        "raw_time": _time_text(time_obj),
        "details": details,
    }


def _source_times(
    si_times: Dict[str, Any],
    fn_times: Dict[str, Any],
    si_present: bool,
    fn_present: bool,
) -> Dict[str, Dict[str, Any]]:
    return {
        "SI": si_times if si_present else {},
        "FN": fn_times if fn_present else {},
    }


def _base_anomalies(times: Dict[str, Dict[str, Any]]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    anomalies: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for source in ("SI", "FN"):
        for field in TIMESTAMP_FIELDS:
            time_obj = times[source].get(field)
            if time_obj is None:
                continue
            if _is_zero(time_obj):
                _add_anomaly(
                    anomalies,
                    source,
                    field,
                    "zero",
                    time_obj,
                    "FILETIME is all zero",
                )
            elif _is_out_of_range(time_obj):
                _add_anomaly(
                    anomalies,
                    source,
                    field,
                    "out_of_range",
                    time_obj,
                    "FILETIME is outside the supported Windows timestamp range",
                )
    return anomalies


def _order_anomalies(
    times: Dict[str, Dict[str, Any]],
    anomalies: Dict[Tuple[str, str], Dict[str, Any]],
) -> None:
    for source in ("SI", "FN"):
        source_times = times[source]
        for earlier_field, later_field, explanation in ORDER_RULES:
            earlier = source_times.get(earlier_field)
            later = source_times.get(later_field)
            if earlier is None or later is None:
                continue

            earlier_dt = getattr(earlier, "dt", None)
            later_dt = getattr(later, "dt", None)
            if (
                earlier_dt is None
                or later_dt is None
                or (earlier_dt - later_dt).total_seconds() <= ORDER_TOLERANCE_SECONDS
            ):
                continue

            other_source = "FN" if source == "SI" else "SI"
            culprit_fields = _order_conflict_culprits(
                source,
                other_source,
                earlier_field,
                later_field,
                earlier,
                later,
                times,
            )
            detail = (
                f"{timestamp_label(source, earlier_field)} ({_time_text(earlier)}) "
                f"is later than {timestamp_label(source, later_field)} ({_time_text(later)}); "
                f"{explanation}"
            )
            for culprit_field in culprit_fields:
                _add_anomaly(
                    anomalies,
                    source,
                    culprit_field,
                    "order_conflict",
                    earlier if culprit_field == earlier_field else later,
                    detail,
                )


def _order_conflict_culprits(
    source: str,
    other_source: str,
    earlier_field: str,
    later_field: str,
    earlier: Any,
    later: Any,
    times: Dict[str, Dict[str, Any]],
) -> List[str]:
    """Use the same field in the other timestamp source to isolate a bad side."""
    other_earlier = times[other_source].get(earlier_field)
    other_later = times[other_source].get(later_field)

    earlier_resolves = (
        _usable_reference(other_earlier)
        and (other_earlier.dt - later.dt).total_seconds() <= CROSS_SOURCE_TOLERANCE_SECONDS
    )
    later_resolves = (
        _usable_reference(other_later)
        and (earlier.dt - other_later.dt).total_seconds() <= CROSS_SOURCE_TOLERANCE_SECONDS
    )

    if earlier_resolves and not later_resolves:
        return [earlier_field]
    if later_resolves and not earlier_resolves:
        return [later_field]
    if earlier_resolves and later_resolves:
        earlier_delta = abs((earlier.dt - other_earlier.dt).total_seconds())
        later_delta = abs((later.dt - other_later.dt).total_seconds())
        return [earlier_field if earlier_delta >= later_delta else later_field]

    # If neither counterpart alone restores ordering, fall back to whichever
    # side disagrees with its counterpart.  Without a usable counterpart the
    # conflict is inherently ambiguous, so both sides are reported.
    mismatched: List[str] = []
    if _usable_reference(other_earlier):
        if abs((earlier.dt - other_earlier.dt).total_seconds()) > CROSS_SOURCE_TOLERANCE_SECONDS:
            mismatched.append(earlier_field)
    if _usable_reference(other_later):
        if abs((later.dt - other_later.dt).total_seconds()) > CROSS_SOURCE_TOLERANCE_SECONDS:
            mismatched.append(later_field)

    if mismatched:
        return mismatched
    return [earlier_field, later_field]


def _usable_reference(time_obj: Any) -> bool:
    return (
        time_obj is not None
        and getattr(time_obj, "dt", None) is not None
        and not _is_zero(time_obj)
        and not _is_out_of_range(time_obj)
    )


def _choose_by_field(
    field: str,
    peers: Dict[str, Any],
    source: str,
) -> Tuple[Optional[Any], str, str, Optional[str]]:
    """Infer a value from same-source peers using timestamp semantics."""
    valid = {
        peer_field: time_obj
        for peer_field, time_obj in peers.items()
        if peer_field != field and _usable_reference(time_obj)
    }
    if not valid:
        return None, "none", "no intact same-field or same-source reference; inference withheld", None

    if field == "crtime":
        reference_field = min(valid, key=lambda name: valid[name].dt)
        reference = valid[reference_field]
        method = "ordering"
        reason = (
            "creation time must not follow modification/change/access; "
            f"earliest intact same-source peer {timestamp_label(source, reference_field)} "
            f"({_time_text(reference)}) used as lower bound"
        )
        return reference, method, reason, reference_field

    if field == "mtime":
        candidates = [name for name in ("ctime", "atime") if name in valid]
        if candidates:
            reference_field = min(candidates, key=lambda name: valid[name].dt)
        else:
            reference_field = min(valid, key=lambda name: valid[name].dt)
        reference = valid[reference_field]
        reason = (
            "modification time must not follow its entry-change event; "
            f"earliest intact same-source upper-bound peer {timestamp_label(source, reference_field)} "
            f"({_time_text(reference)}) used"
        )
        return reference, "ordering", reason, reference_field

    if field == "ctime":
        candidates = [name for name in ("crtime", "mtime") if name in valid]
        reference_field = max(candidates, key=lambda name: valid[name].dt) if candidates else max(
            valid, key=lambda name: valid[name].dt
        )
        reference = valid[reference_field]
        reason = (
            "entry-change time must not precede creation or modification; "
            f"latest intact same-source lower-bound peer {timestamp_label(source, reference_field)} "
            f"({_time_text(reference)}) used"
        )
        return reference, "ordering", reason, reference_field

    if field == "atime":
        candidates = [name for name in ("crtime", "mtime", "ctime") if name in valid]
        reference_field = max(candidates, key=lambda name: valid[name].dt) if candidates else max(
            valid, key=lambda name: valid[name].dt
        )
        reference = valid[reference_field]
        reason = (
            "access time must not precede creation; "
            f"latest intact same-source activity peer {timestamp_label(source, reference_field)} "
            f"({_time_text(reference)}) used as bounded estimate"
        )
        return reference, "ordering", reason, reference_field

    return None, "none", "no inference rule for timestamp field; inference withheld", None


def _infer_repair(
    source: str,
    field: str,
    times: Dict[str, Dict[str, Any]],
    anomalous_keys: Dict[Tuple[str, str], Dict[str, Any]],
) -> Dict[str, Any]:
    other_source = "FN" if source == "SI" else "SI"
    other_time = times[other_source].get(field)
    other_key = (other_source, field)

    if _usable_reference(other_time) and other_key not in anomalous_keys:
        return {
            "source": source,
            "field": field,
            "label": timestamp_label(source, field),
            "inferred_time": _iso_time(other_time),
            "method": "counterpart",
            "confidence": "high",
            "basis": (
                f"same-field intact counterpart {timestamp_label(other_source, field)} "
                f"({_time_text(other_time)})"
            ),
            "reference_source": other_source,
            "reference_field": field,
            "reference_time": _time_text(other_time),
        }

    trusted_peers = {
        peer_field: time_obj
        for peer_field, time_obj in times[source].items()
        if (source, peer_field) not in anomalous_keys
    }
    reference, method, reason, reference_field = _choose_by_field(
        field, trusted_peers, source
    )
    if reference is None:
        return {
            "source": source,
            "field": field,
            "label": timestamp_label(source, field),
            "inferred_time": None,
            "method": "none",
            "confidence": "none",
            "basis": reason,
            "reference_source": None,
            "reference_field": None,
            "reference_time": None,
        }

    return {
        "source": source,
        "field": field,
        "label": timestamp_label(source, field),
        "inferred_time": _iso_time(reference),
        "method": method,
        "confidence": "medium",
        "basis": reason,
        "reference_source": source,
        "reference_field": reference_field,
        "reference_time": _time_text(reference),
    }


def analyze_timestamps(
    si_times: Dict[str, Any],
    fn_times: Dict[str, Any],
    si_present: bool,
    fn_present: bool,
) -> Dict[str, Any]:
    """Return a JSON-serializable timestamp integrity analysis.

    Only attributes that were actually parsed are considered.  This avoids
    treating the all-zero placeholders on unused MFT slots as evidence of
    timestamp tampering.
    """
    times = _source_times(si_times, fn_times, si_present, fn_present)
    anomaly_map = _base_anomalies(times)
    _order_anomalies(times, anomaly_map)

    anomalies = [
        anomaly_map[key]
        for key in sorted(
            anomaly_map,
            key=lambda item: (
                0 if item[0] == "SI" else 1,
                TIMESTAMP_FIELDS.index(item[1]),
            ),
        )
    ]

    repairs: List[Dict[str, Any]] = []
    repaired_si: Dict[str, Optional[str]] = {}
    repaired_fn: Dict[str, Optional[str]] = {}
    for anomaly in anomalies:
        repair = _infer_repair(
            anomaly["source"], anomaly["field"], times, anomaly_map
        )
        repair["anomaly_kind"] = anomaly["kind"]
        repairs.append(repair)
        target = repaired_si if anomaly["source"] == "SI" else repaired_fn
        target[anomaly["field"]] = repair["inferred_time"]

    anomaly_summary = "; ".join(
        f"{item['label']}={item['kind']} (raw={item['raw_value']}): {item['details']}"
        for item in anomalies
    )
    repair_summary = "; ".join(
        (
            f"{item['label']}->{item['inferred_time']} "
            f"[{item['basis']}]"
            if item["inferred_time"]
            else f"{item['label']}->inference unavailable [{item['basis']}]"
        )
        for item in repairs
    )
    basis_summary = "; ".join(
        f"{item['label']}: {item['basis']}" for item in repairs
    )

    return {
        "status": "anomalous" if anomalies else "normal",
        "anomalies": anomalies,
        "repairs": repairs,
        "repaired_si_times": repaired_si,
        "repaired_fn_times": repaired_fn,
        "anomaly_summary": anomaly_summary,
        "repair_summary": repair_summary,
        "repair_basis_summary": basis_summary,
    }


def timestamp_analysis_json(analysis: Dict[str, Any]) -> str:
    """Compact deterministic JSON used in tabular outputs."""
    if not isinstance(analysis, dict) or not analysis.get("anomalies"):
        return ""
    return json.dumps(analysis, sort_keys=True, separators=(",", ":"))
