from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Optional

import pandas as pd


def parse_snort_alerts(content: bytes | str) -> pd.DataFrame:
    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8")
        except Exception:
            text = content.decode("latin-1", errors="ignore")
    else:
        text = content

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    rows = []
    fast_re = re.compile(r"\[(?:\*\*?)\].*?\[(?P<sid>\d+:\d+:\d+)\]\s*(?P<msg>.*?)\s*\[\*\*\].*?\{(?P<proto>\w+)\}\s*(?P<src>[0-9\.]+)(?::(?P<sport>\d+))?\s*->\s*(?P<dst>[0-9\.]+)(?::(?P<dport>\d+))?")
    ts_re = re.compile(r"(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)")

    for ln in lines:
        if ln.startswith("{") and ln.endswith("}"):
            try:
                obj = json.loads(ln)
                rows.append({
                    "timestamp": obj.get("timestamp"),
                    "sid": obj.get("sid") or obj.get("generator_id"),
                    "msg": obj.get("msg") or obj.get("signature_message"),
                    "proto": obj.get("proto"),
                    "src": obj.get("src_ip") or obj.get("src"),
                    "dst": obj.get("dst_ip") or obj.get("dst"),
                    "sport": obj.get("src_port") or obj.get("sport"),
                    "dport": obj.get("dst_port") or obj.get("dport"),
                    "raw": ln,
                })
                continue
            except Exception:
                pass

        m = fast_re.search(ln)
        if m:
            sid = m.group("sid")
            try:
                sid_int = int(sid.split(":")[1])
            except Exception:
                sid_int = None
            proto = m.group("proto")
            src = m.group("src")
            dst = m.group("dst")
            sport = m.group("sport")
            dport = m.group("dport")
            ts_match = ts_re.search(ln)
            ts_val: Optional[datetime] = None
            if ts_match:
                ts_text = ts_match.group("ts")
                try:
                    now = datetime.now()
                    ts_parsed = datetime.strptime(ts_text, "%m/%d-%H:%M:%S")
                    ts_val = ts_parsed.replace(year=now.year)
                except Exception:
                    ts_val = None

            rows.append({
                "timestamp": ts_val,
                "sid": sid_int,
                "msg": m.group("msg").strip(),
                "proto": proto,
                "src": src,
                "dst": dst,
                "sport": int(sport) if sport else None,
                "dport": int(dport) if dport else None,
                "raw": ln,
            })
            continue

        rows.append({"timestamp": None, "sid": None, "msg": None, "proto": None, "src": None, "dst": None, "sport": None, "dport": None, "raw": ln})

    df = pd.DataFrame(rows)
    return df


def correlate_alerts_with_packets(alerts: pd.DataFrame, packets: pd.DataFrame, time_window: float = 2.0) -> pd.DataFrame:
    if alerts.empty or packets.empty:
        alerts = alerts.copy()
        alerts["matched_packets"] = 0
        return alerts

    packets = packets.copy()
    if "timestamp" not in packets.columns:
        packets["timestamp"] = 0

    matched_counts = []
    for _, a in alerts.iterrows():
        src = a.get("src")
        dst = a.get("dst")
        sport = a.get("sport")
        dport = a.get("dport")
        ts = a.get("timestamp")
        subset = packets
        if pd.notna(src):
            subset = subset[(subset["src"] == src) | (subset["dst"] == src)]
        if pd.notna(dst):
            subset = subset[(subset["src"] == dst) | (subset["dst"] == dst)]
        if pd.notna(sport):
            subset = subset[(subset["sport"] == sport) | (subset["dport"] == sport)]
        if pd.notna(dport):
            subset = subset[(subset["sport"] == dport) | (subset["dport"] == dport)]
        if ts and pd.notna(ts):
            try:
                if isinstance(ts, datetime):
                    pkt_ts = pd.to_datetime(subset["timestamp"], unit="s", errors="coerce")
                    lower = ts - pd.Timedelta(seconds=time_window)
                    upper = ts + pd.Timedelta(seconds=time_window)
                    subset = subset[(pkt_ts >= lower) & (pkt_ts <= upper)]
                else:
                    pass
            except Exception:
                pass
        matched_counts.append(len(subset))

    alerts = alerts.copy()
    alerts["matched_packets"] = matched_counts
    return alerts


def parse_unified2(file_bytes: bytes) -> pd.DataFrame:
    """Attempt to parse unified2 binary alert files into a DataFrame.

    This function requires an external library (e.g. `python-unified2` or `u2`).
    If no supported library is available, a RuntimeError with installation
    instructions is raised.
    """
    # Try to import a known unified2 library
    try:
        import unified2 as u2  # type: ignore
    except Exception:
        try:
            import u2 as u2  # type: ignore
        except Exception:
            raise RuntimeError(
                "Unified2 parsing requires an external package such as 'python-unified2'.\n"
                "Install with: pip install python-unified2\n"
                "After installing, this function will attempt to parse unified2 binary alerts."
            )

    # If we reach here, we have a module `u2`/`unified2`. The exact API differs
    # across libraries; attempt a few common reader entrypoints. If none match,
    # raise a helpful error.
    reader = None
    if hasattr(u2, "Unified2RecordReader"):
        ReaderCls = getattr(u2, "Unified2RecordReader")
        # many libs expect a file path; we don't have a path here, so write to a temp file
        import tempfile

        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(file_bytes)
            tmp_path = fh.name
        reader = ReaderCls(tmp_path)
    elif hasattr(u2, "Reader"):
        ReaderCls = getattr(u2, "Reader")
        import io as _io

        reader = ReaderCls(_io.BytesIO(file_bytes))
    else:
        raise RuntimeError("Found a unified2 library but its API is not supported by this helper.")

    # Collect a permissive record list. The exact record attributes differ; attempt
    # to extract common fields where present.
    rows = []
    for rec in reader:
        # Attempt common attribute names
        sid = getattr(rec, "signature_sid", None) or getattr(rec, "sid", None)
        timestamp = getattr(rec, "timestamp", None)
        src = getattr(rec, "src_ip", None) or getattr(rec, "ip_src", None)
        dst = getattr(rec, "dst_ip", None) or getattr(rec, "ip_dst", None)
        sport = getattr(rec, "src_port", None)
        dport = getattr(rec, "dst_port", None)
        msg = getattr(rec, "msg", None) or getattr(rec, "signature_message", None)
        rows.append({
            "timestamp": timestamp,
            "sid": sid,
            "msg": msg,
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "raw_record": rec,
        })

    df = pd.DataFrame(rows)
    return df
