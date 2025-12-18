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
    parse_snort_alerts,
    correlate_alerts_with_packets,
    parse_unified2,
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
    snort_file = st.file_uploader("Snort alert log (text or JSON lines)", type=["log", "txt", "json", "alerts"], key="snort")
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

    # Snort ingestion panel
    st.subheader("Snort Alerts (optional)")
    if snort_file is not None:
        snort_bytes = snort_file.read()
        try:
            alerts_df = parse_snort_alerts(snort_bytes)
        except Exception as exc:
            st.error(f"Error parsing Snort log: {exc}")
            alerts_df = None

        if alerts_df is not None:
            st.write("Parsed alerts")
            st.dataframe(alerts_df.head(50), width="stretch")

            # If a PCAP was also uploaded, show correlation counts
            if uploaded_file is not None and 'df' in locals():
                corr = correlate_alerts_with_packets(alerts_df, df)
                st.write("Alert → packet correlation (matched packet counts)")
                st.dataframe(corr[["timestamp", "sid", "msg", "src", "dst", "sport", "dport", "matched_packets"]].head(50), width="stretch")
            else:
                st.info("Upload a PCAP to correlate alerts with packets.")
