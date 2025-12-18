"""Backend functions for parsing and analysing PCAPs.

This module contains the core parsing and analysis functions previously in
the top-level script. Port and protocol maps are loaded at runtime from
JSON files in the `config/port_maps` directory to keep the code clean.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from collections import defaultdict

import pandas as pd

try:
    from scapy.all import rdpcap, IP, TCP, UDP
except ImportError:  # pragma: no cover
    rdpcap = None  # type: ignore
    IP = None      # type: ignore
    TCP = None     # type: ignore
    UDP = None     # type: ignore

try:
    from sklearn.ensemble import IsolationForest
except ImportError:  # pragma: no cover
    IsolationForest = None  # type: ignore


_CONFIG_DIR = Path(__file__).resolve().parents[1] / "config" / "port_maps"


def _load_json_file(name: str) -> Dict:
    path = _CONFIG_DIR / name
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def get_proto_map() -> Dict[int, str]:
    data = _load_json_file("protocols.json")
    try:
        return {int(k): v for k, v in data.items()}
    except Exception:
        return {}


def get_port_service_map() -> Dict[int, str]:
    data = _load_json_file("services.json")
    try:
        return {int(k): v for k, v in data.items()}
    except Exception:
        return {}


def parse_pcap(pcap_bytes: bytes) -> pd.DataFrame:
    if rdpcap is None:
        raise RuntimeError(
            "Scapy is required to parse PCAP files. Please install it via pip:\n    pip install scapy"
        )
    buffer = io.BytesIO(pcap_bytes)
    packets = rdpcap(buffer)
    rows = []
    for pkt in packets:
        if IP and IP in pkt:
            ip_layer = pkt[IP]
            src = ip_layer.src
            dst = ip_layer.dst
            proto = ip_layer.proto
            length = len(pkt)
            timestamp = pkt.time
            sport: Optional[int] = None
            dport: Optional[int] = None
            if TCP and TCP in pkt:
                sport = int(pkt[TCP].sport)
                dport = int(pkt[TCP].dport)
            elif UDP and UDP in pkt:
                sport = int(pkt[UDP].sport)
                dport = int(pkt[UDP].dport)
            rows.append({
                "src": src,
                "dst": dst,
                "proto": proto,
                "length": length,
                "timestamp": timestamp,
                "sport": sport,
                "dport": dport,
            })
    df = pd.DataFrame(rows)
    return df


def protocol_breakdown(df: pd.DataFrame) -> pd.DataFrame:
    proto_map = get_proto_map()
    counts = df["proto"].value_counts().reset_index()
    counts.columns = ["proto", "count"]
    counts["name"] = counts["proto"].map(lambda x: proto_map.get(int(x), f"Protocol {x}"))
    return counts[["name", "count"]].sort_values("count", ascending=False)


def compute_bandwidth_usage(df: pd.DataFrame) -> pd.DataFrame:
    bytes_sent = df.groupby("src")["length"].sum().rename("bytes_sent")
    bytes_recv = df.groupby("dst")["length"].sum().rename("bytes_received")
    combined = pd.concat([bytes_sent, bytes_recv], axis=1).fillna(0)
    combined["total_bytes"] = combined["bytes_sent"] + combined["bytes_received"]
    combined = combined.sort_values("total_bytes", ascending=False)
    combined.reset_index(inplace=True)
    combined.rename(columns={"index": "host"}, inplace=True)
    return combined


def top_talkers_reason(df: pd.DataFrame, host: str, top_n_ports: int = 3) -> str:
    port_service_map = get_port_service_map()
    relevant = df[(df["src"] == host) | (df["dst"] == host)].copy()
    port_series = pd.concat([relevant["sport"], relevant["dport"]]).dropna().astype(int)
    if port_series.empty:
        return "No transport-layer ports observed for this host."
    top_ports = port_series.value_counts().head(top_n_ports).index.tolist()
    descriptions = []
    for port in top_ports:
        service = port_service_map.get(port, f"Port {port}")
        descriptions.append(service)
    explanation = ", ".join(descriptions)
    return f"Major services observed: {explanation}."


def detect_port_scans(df: pd.DataFrame, threshold: int = 100) -> List[Tuple[str, int]]:
    port_df = df.dropna(subset=["sport", "dport"])
    port_counts = port_df.groupby("src")["dport"].nunique()
    flagged = [(host, int(count)) for host, count in port_counts.items() if count > threshold]
    return flagged


def compute_anomaly_scores(df: pd.DataFrame, n_estimators: int = 100) -> pd.DataFrame:
    if IsolationForest is None:
        raise RuntimeError(
            "scikit-learn is required for anomaly detection. Please install it via pip:\n    pip install scikit-learn"
        )
    df = df.sort_values("timestamp").copy()
    df["time_delta"] = df["timestamp"].diff().fillna(0)
    features = df[["length", "time_delta"]].values
    clf = IsolationForest(n_estimators=n_estimators, contamination='auto', random_state=42)
    clf.fit(features)
    scores = clf.score_samples(features)
    df["anomaly_score"] = scores
    return df
