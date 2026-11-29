import sqlite3

import pandas as pd
import streamlit as st

st.set_page_config(page_title="NetSentinel", layout="wide")
st.title("NetSentinel")
st.caption("Network traffic analyzer and intrusion detector")


def load_packets(db_path="netsentinel.db"):
    conn = sqlite3.connect(db_path)
    df = pd.read_sql_query("SELECT * FROM packets", conn)
    conn.close()
    df["time"] = pd.to_datetime(df["timestamp"], unit="s")
    return df


df = load_packets()

if df.empty:
    st.warning("No packets in the database. Run load_pcap.py first.")
    st.stop()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Packets", f"{len(df):,}")
c2.metric("Unique source IPs", df["src_ip"].nunique())
c3.metric("Top protocol", df["protocol"].value_counts().idxmax())
c4.metric("Data volume (KB)", f"{df['length'].sum() / 1024:,.0f}")

bucket = st.sidebar.selectbox("Time bucket", ["1s", "10s", "30s", "1min"], index=1)

st.subheader("Packets over time")
per_time = df.set_index("time").resample(bucket).size()
st.line_chart(per_time)

left, right = st.columns(2)

with left:
    st.subheader("Protocol split")
    st.bar_chart(df["protocol"].value_counts())

    st.subheader("Top destination ports")
    ports = df["dst_port"].dropna().astype(int).astype(str).value_counts().head(10)
    st.bar_chart(ports)

with right:
    st.subheader("Top talkers (source IPs)")
    st.bar_chart(df["src_ip"].value_counts().head(10))

    st.subheader("Latest packets")
    st.dataframe(
        df[["time", "src_ip", "dst_ip", "protocol", "dst_port", "length"]].tail(20),
        use_container_width="stretch",
    )

from netsentinel.detectors import run_all_detectors

st.divider()
st.subheader("Detected alerts")
alerts = run_all_detectors(df)
if alerts.empty:
    st.success("No suspicious activity detected.")
else:
    st.error(f"{len(alerts)} alert(s) detected")
    st.dataframe(alerts, use_container_width="stretch")