"""Streamlit frontend that uses the backend analysis functions."""
from __future__ import annotations

from typing import Optional

try:
    import streamlit as st
except Exception:  # pragma: no cover - streamlit may not be installed in test env
    st = None  # type: ignore

from app.backend import (
    parse_pcap,
    protocol_breakdown,
    compute_bandwidth_usage,
    top_talkers_reason,
    detect_port_scans,
    compute_anomaly_scores,
)


def run_ui() -> None:
    if st is None:
        raise RuntimeError(
            "Streamlit is not available. Install it with `pip install streamlit`"
        )
    st.set_page_config(page_title="AI PCAP Analyzer", layout="wide")
    st.title("AI-Powered PCAP Analyzer")
    st.write(
        "Upload a PCAP file to analyse protocols, identify top talkers, detect potential intrusions, and find anomalies."
    )
    uploaded_file = st.file_uploader("PCAP file", type=["pcap", "pcapng"])
    if uploaded_file is not None:
        pcap_bytes = uploaded_file.read()
        try:
            df = parse_pcap(pcap_bytes)
        except RuntimeError as exc:
            st.error(str(exc))
            return

        st.subheader("Protocol Breakdown")
        proto_counts = protocol_breakdown(df)
        st.dataframe(proto_counts, width="stretch")

        st.subheader("Top Talkers")
        bw_df = compute_bandwidth_usage(df)
        st.dataframe(bw_df.head(10), width="stretch")
        if not bw_df.empty:
            top_host = bw_df.iloc[0]["host"]
            reason = top_talkers_reason(df, top_host)
            st.info(f"The host {top_host} is the top talker. {reason}")

        st.subheader("Intrusion Detection (Port Scans)")
        scans = detect_port_scans(df)
        if scans:
            for host, count in scans:
                st.warning(f"Potential port scan detected from {host} (contacted {count} unique ports)")
        else:
            st.success("No obvious port scans detected.")

        st.subheader("Anomaly Detection")
        if st.checkbox("Run anomaly detection (may be slow)"):
            try:
                anomaly_df = compute_anomaly_scores(df)
            except RuntimeError as exc:
                st.error(str(exc))
                return
            st.write("Anomaly scores (lower means more anomalous). Displaying the 10 most anomalous packets:")
            top_anomalies = anomaly_df.nsmallest(10, "anomaly_score")
            st.dataframe(
                top_anomalies[["src", "dst", "length", "time_delta", "anomaly_score"]],
                width="stretch",
            )
