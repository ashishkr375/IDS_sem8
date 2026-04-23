from pathlib import Path

from iot_botnet_detector.data import read_zeek_conn_log
from iot_botnet_detector.features import split_xy


def test_sample_parser_reads_labels() -> None:
    frame = read_zeek_conn_log(Path("data/sample/sample_conn.log.labeled"))
    assert len(frame) == 10
    assert frame["target"].sum() == 5
    assert frame["is_mirai"].sum() == 5


def test_feature_split_contains_engineered_columns() -> None:
    frame = read_zeek_conn_log(Path("data/sample/sample_conn.log.labeled"))
    x, y = split_xy(frame)
    assert "bytes_per_packet" in x.columns
    assert "orig_resp_byte_ratio" in x.columns
    assert y.tolist().count(1) == 5

