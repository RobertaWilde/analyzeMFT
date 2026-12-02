import asyncio
import csv
import json
import struct
from datetime import datetime, timedelta

import pytest

from src.analyzeMFT.constants import CSV_HEADER, MFT_RECORD_SIZE
from src.analyzeMFT.mft_analyzer import MftAnalyzer
from src.analyzeMFT.mft_record import MftRecord
from src.analyzeMFT.test_generator import MFTTestGenerator
from src.analyzeMFT.windows_time import WindowsTime


SI_TIME_OFFSET = 56 + 24
FN_TIME_OFFSET = 56 + 72 + 24 + 8
TIME_FIELD_OFFSETS = {
    'crtime': 0,
    'mtime': 8,
    'ctime': 16,
    'atime': 24,
}


def _filetime(moment: datetime) -> int:
    return MFTTestGenerator().windows_time(moment)


def _set_time(raw_record: bytearray, base_offset: int, field: str, value: int) -> None:
    struct.pack_into('<Q', raw_record, base_offset + TIME_FIELD_OFFSETS[field], value)


def _make_record(record_number: int = 1, mutate=None) -> bytes:
    raw_record = bytearray(
        MFTTestGenerator().create_mft_record(
            record_number,
            filename=f"evidence_{record_number}.txt",
            parent_ref=5,
        )
    )
    if mutate:
        mutate(raw_record)
    return bytes(raw_record)


def _write_image(path, mutate=None, record_count=6) -> str:
    records = []
    for record_number in range(record_count):
        mutation = mutate if record_number == 5 else None
        records.append(_make_record(record_number, mutation))
    path.write_bytes(b''.join(records))
    return str(path)


async def _analyze_to_csv(mft_path, csv_path):
    analyzer = MftAnalyzer(mft_path, csv_path, export_format='csv')
    await analyzer.analyze()
    with open(csv_path, 'r', newline='', encoding='utf-8') as handle:
        return list(csv.DictReader(handle))


def test_zeroed_timestamp_preserved_and_repaired_from_counterpart():
    def mutate(raw_record):
        _set_time(raw_record, SI_TIME_OFFSET, 'crtime', 0)
        _set_time(raw_record, FN_TIME_OFFSET, 'mtime', 0)

    record = MftRecord(_make_record(mutate=mutate))
    anomalies = {(item['source'], item['field']): item for item in record.timestamp_anomalies}

    assert set(anomalies) == {('SI', 'crtime'), ('FN', 'mtime')}
    assert anomalies[('SI', 'crtime')]['kind'] == 'zero'
    assert anomalies[('SI', 'crtime')]['raw_value'] == 0
    assert record.si_times['crtime'].dt is None
    assert record.repaired_si_times['crtime'] == record.fn_times['crtime'].dtstr
    assert record.repaired_fn_times['mtime'] == record.si_times['mtime'].dtstr
    assert all(
        item['method'] == 'counterpart' and item['basis']
        for item in record.timestamp_repairs
    )


def test_out_of_range_timestamp_is_marked_and_repaired():
    def mutate(raw_record):
        _set_time(raw_record, SI_TIME_OFFSET, 'atime', 0xFFFFFFFFFFFFFFFF)
        _set_time(raw_record, FN_TIME_OFFSET, 'ctime', 0xFFFFFFFFFFFFFFFF)

    record = MftRecord(_make_record(mutate=mutate))
    anomalies = {(item['source'], item['field']): item for item in record.timestamp_anomalies}

    assert set(anomalies) == {('SI', 'atime'), ('FN', 'ctime')}
    assert anomalies[('SI', 'atime')]['kind'] == 'out_of_range'
    assert anomalies[('FN', 'ctime')]['kind'] == 'out_of_range'
    assert record.repaired_si_times['atime'] == record.fn_times['atime'].dtstr
    assert record.repaired_fn_times['ctime'] == record.si_times['ctime'].dtstr
    assert 'counterpart' in record.timestamp_repair_basis_summary


def test_order_conflict_isolates_the_field_that_disagrees_with_counterpart():
    future = datetime.now() + timedelta(days=30)

    def mutate(raw_record):
        _set_time(raw_record, SI_TIME_OFFSET, 'crtime', _filetime(future))

    record = MftRecord(_make_record(mutate=mutate))

    assert len(record.timestamp_anomalies) == 1
    anomaly = record.timestamp_anomalies[0]
    assert (anomaly['source'], anomaly['field']) == ('SI', 'crtime')
    assert anomaly['kind'] == 'order_conflict'
    assert record.repaired_si_times['crtime'] == record.fn_times['crtime'].dtstr
    assert 'counterpart' in record.timestamp_repairs[0]['basis']


def test_unparsed_or_absent_attributes_are_not_false_positives():
    empty_slot = MftRecord(b'\x00' * MFT_RECORD_SIZE)
    normal_record = MftRecord(_make_record())

    assert not empty_slot.has_timestamp_anomalies()
    assert not normal_record.has_timestamp_anomalies()
    assert normal_record.timestamp_status == 'normal'


def test_csv_extension_preserves_existing_columns():
    record = MftRecord(_make_record())
    row = record.to_csv()

    assert len(row) == len(CSV_HEADER)
    assert CSV_HEADER[:50] == [
        'Record Number', 'Record Status', 'Record Type', 'File Type',
        'Sequence Number', 'Parent Record Number', 'Parent Record Sequence Number',
        'Filename', 'Filepath', 'SI Creation Time', 'SI Modification Time',
        'SI Access Time', 'SI Entry Time', 'FN Creation Time',
        'FN Modification Time', 'FN Access Time', 'FN Entry Time',
        'Object ID', 'Birth Volume ID', 'Birth Object ID', 'Birth Domain ID',
        'Has Standard Information', 'Has Attribute List', 'Has File Name',
        'Has Volume Name', 'Has Volume Information', 'Has Data',
        'Has Index Root', 'Has Index Allocation', 'Has Bitmap',
        'Has Reparse Point', 'Has EA Information', 'Has EA',
        'Has Logged Utility Stream', 'Attribute List Details',
        'Security Descriptor', 'Volume Name', 'Volume Information',
        'Data Attribute', 'Index Root', 'Index Allocation', 'Bitmap',
        'Reparse Point', 'EA Information', 'EA', 'Logged Utility Stream',
        'MD5', 'SHA256', 'SHA512', 'CRC32',
    ]
    assert CSV_HEADER[-5:] == [
        'Timestamp Status',
        'Timestamp Anomalies',
        'Timestamp Repairs',
        'Timestamp Repair Basis',
        'Timestamp Analysis',
    ]


@pytest.mark.integration
def test_three_anomalous_images_are_fully_marked(tmp_path):
    now = datetime.now()

    def zeroed(raw):
        _set_time(raw, SI_TIME_OFFSET, 'crtime', 0)
        _set_time(raw, FN_TIME_OFFSET, 'mtime', 0)

    def out_of_range(raw):
        _set_time(raw, SI_TIME_OFFSET, 'atime', 0xFFFFFFFFFFFFFFFF)
        _set_time(raw, FN_TIME_OFFSET, 'ctime', 0xFFFFFFFFFFFFFFFF)

    def contradictory(raw):
        _set_time(raw, SI_TIME_OFFSET, 'crtime', _filetime(now + timedelta(days=30)))
        _set_time(raw, FN_TIME_OFFSET, 'atime', _filetime(now - timedelta(days=30)))

    cases = {
        'zeroed': (
            zeroed,
            {('SI', 'crtime', 'zero'), ('FN', 'mtime', 'zero')},
        ),
        'out_of_range': (
            out_of_range,
            {
                ('SI', 'atime', 'out_of_range'),
                ('FN', 'ctime', 'out_of_range'),
            },
        ),
        'contradictory': (
            contradictory,
            {
                ('SI', 'crtime', 'order_conflict'),
                ('FN', 'atime', 'order_conflict'),
            },
        ),
    }

    for name, (mutate, expected) in cases.items():
        mft_path = _write_image(tmp_path / f'{name}.mft', mutate)
        rows = asyncio.run(_analyze_to_csv(mft_path, str(tmp_path / f'{name}.csv')))
        target = next(row for row in rows if row['Record Number'] == '5')
        analysis = json.loads(target['Timestamp Analysis'])

        observed = {
            (item['source'], item['field'], item['kind'])
            for item in analysis['anomalies']
        }
        assert observed == expected
        assert target['Timestamp Status'] == 'anomalous'
        assert target['Timestamp Anomalies']
        assert target['Timestamp Repairs']
        assert target['Timestamp Repair Basis']
        for anomaly in analysis['anomalies']:
            assert anomaly['details']
        for repair in analysis['repairs']:
            assert repair['basis']
            assert repair['inferred_time']

        for row in rows:
            if row['Record Number'] != '5':
                assert row['Timestamp Status'] == 'normal'
                assert row['Timestamp Anomalies'] == ''
                assert row['Timestamp Repairs'] == ''
                assert row['Timestamp Repair Basis'] == ''


@pytest.mark.integration
def test_normal_image_has_zero_timestamp_false_positives(tmp_path):
    mft_path = _write_image(tmp_path / 'normal.mft', record_count=20)
    rows = asyncio.run(_analyze_to_csv(mft_path, str(tmp_path / 'normal.csv')))

    assert len(rows) == 20
    assert all(row['Timestamp Status'] == 'normal' for row in rows)
    assert all(row['Timestamp Anomalies'] == '' for row in rows)
    assert all(row['Timestamp Repairs'] == '' for row in rows)


def test_windows_time_preserves_zero_and_flags_overflow():
    zero = WindowsTime(0, 0)
    overflow = WindowsTime(0xFFFFFFFF, 0xFFFFFFFF)
    pre_unix_epoch = WindowsTime(1, 0)
    unix_epoch = WindowsTime(116444736000000000 & 0xFFFFFFFF, 116444736000000000 >> 32)

    assert zero.is_zero
    assert zero.raw_value == 0
    assert overflow.is_out_of_range
    assert overflow.raw_value == 0xFFFFFFFFFFFFFFFF
    assert pre_unix_epoch.dt is not None
    assert not pre_unix_epoch.is_out_of_range
    assert unix_epoch.is_valid()
