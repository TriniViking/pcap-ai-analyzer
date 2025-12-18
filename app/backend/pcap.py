from __future__ import annotations

import io
from typing import Optional

from scapy.all import rdpcap, IP, TCP, UDP
import pandas as pd

from .utils import get_proto_map, get_port_service_map


def parse_pcap(pcap_bytes: bytes) -> pd.DataFrame:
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


def detect_port_scans(df: pd.DataFrame, threshold: int = 100):
    port_df = df.dropna(subset=["sport", "dport"])
    port_counts = port_df.groupby("src")["dport"].nunique()
    flagged = [(host, int(count)) for host, count in port_counts.items() if count > threshold]
    return flagged
