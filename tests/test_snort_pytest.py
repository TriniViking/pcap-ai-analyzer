import pandas as pd

from app.backend import parse_snort_alerts, correlate_alerts_with_packets


def test_parse_snort_fast_line():
    line = "[**] [1:1000001:0] TEST ALERT [**] [Priority: 0] {TCP} 192.168.0.2:12345 -> 10.0.0.5:80"
    df = parse_snort_alerts(line)
    assert not df.empty
    assert df.iloc[0]["src"] == "192.168.0.2"
    assert df.iloc[0]["dst"] == "10.0.0.5"
    assert df.iloc[0]["proto"].upper() == "TCP"


def test_parse_snort_json_line_and_correlation():
    json_line = '{"timestamp": "2025-12-17T12:00:00Z", "sid": 2000001, "msg": "JSON ALERT", "proto": "UDP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 5555, "dst_port": 53}'
    alerts = parse_snort_alerts(json_line)
    assert not alerts.empty
    assert alerts.iloc[0]["sid"] == 2000001

    # Create a tiny packets DataFrame to correlate
    pkts = pd.DataFrame([
        {"src": "10.0.0.1", "dst": "10.0.0.2", "sport": 5555, "dport": 53, "timestamp": 0},
    ])
    corr = correlate_alerts_with_packets(alerts, pkts)
    assert "matched_packets" in corr.columns
    assert corr.iloc[0]["matched_packets"] >= 1
