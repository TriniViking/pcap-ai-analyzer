import os
import sys
import pandas as pd
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import backend


@pytest.fixture
def sample_df():
    return pd.DataFrame([
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": 6, "length": 100, "timestamp": 1.0, "sport": 12345, "dport": 80},
        {"src": "10.0.0.2", "dst": "10.0.0.1", "proto": 6, "length": 200, "timestamp": 2.0, "sport": 80, "dport": 12345},
        {"src": "10.0.0.3", "dst": "10.0.0.4", "proto": 17, "length": 150, "timestamp": 3.0, "sport": 5555, "dport": 53},
        {"src": "10.0.0.1", "dst": "10.0.0.5", "proto": 6, "length": 50, "timestamp": 4.0, "sport": 12346, "dport": 443},
    ])


def test_protocol_breakdown(sample_df):
    proto = backend.protocol_breakdown(sample_df)
    names = set(proto["name"].tolist())
    assert any("TCP" in n for n in names)


def test_compute_bandwidth_usage(sample_df):
    bw = backend.compute_bandwidth_usage(sample_df)
    assert bw.iloc[0]["host"] == "10.0.0.1"


def test_top_talkers_reason(sample_df):
    reason = backend.top_talkers_reason(sample_df, "10.0.0.1", top_n_ports=2)
    assert isinstance(reason, str) and "Major services observed" in reason


def test_detect_port_scans(sample_df):
    scans = backend.detect_port_scans(sample_df, threshold=1)
    assert any(item[0] == "10.0.0.1" for item in scans)


def test_compute_anomaly_scores(sample_df):
    try:
        result = backend.compute_anomaly_scores(sample_df)
    except RuntimeError:
        pytest.skip("scikit-learn not available; skipping anomaly test")
    assert "anomaly_score" in result.columns
