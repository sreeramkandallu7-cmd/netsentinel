import pandas as pd

COLUMNS = ["time", "severity", "type", "source", "detail"]


def detect_port_scans(df, window=10, min_ports=20):
    tcp = df[(df["protocol"] == "TCP") & df["dst_port"].notna()].copy()
    if tcp.empty:
        return []
    tcp["win"] = (tcp["timestamp"] // window).astype(int)
    grouped = (
        tcp.groupby(["src_ip", "dst_ip", "win"])
        .agg(ports=("dst_port", "nunique"), first_ts=("timestamp", "min"))
        .reset_index()
    )
    alerts = []
    for _, r in grouped[grouped["ports"] >= min_ports].iterrows():
        alerts.append({
            "time": pd.to_datetime(r["first_ts"], unit="s"),
            "severity": "High",
            "type": "Port scan",
            "source": r["src_ip"],
            "detail": f"{int(r['ports'])} ports on {r['dst_ip']} in {window}s",
        })
    return alerts


def detect_syn_flood(df, window=10, min_syn=200):
    syn = df[df["tcp_flags"] == "S"].copy()
    if syn.empty:
        return []
    syn["win"] = (syn["timestamp"] // window).astype(int)
    grouped = (
        syn.groupby(["src_ip", "win"])
        .agg(count=("timestamp", "size"), first_ts=("timestamp", "min"))
        .reset_index()
    )
    alerts = []
    for _, r in grouped[grouped["count"] >= min_syn].iterrows():
        alerts.append({
            "time": pd.to_datetime(r["first_ts"], unit="s"),
            "severity": "High",
            "type": "SYN flood",
            "source": r["src_ip"],
            "detail": f"{int(r['count'])} SYN packets in {window}s",
        })
    return alerts


def detect_dns_burst(df, window=60, min_queries=150):
    dns = df[(df["protocol"] == "UDP") & (df["dst_port"] == 53)].copy()
    if dns.empty:
        return []
    dns["win"] = (dns["timestamp"] // window).astype(int)
    grouped = (
        dns.groupby(["src_ip", "win"])
        .agg(count=("timestamp", "size"), first_ts=("timestamp", "min"))
        .reset_index()
    )
    alerts = []
    for _, r in grouped[grouped["count"] >= min_queries].iterrows():
        alerts.append({
            "time": pd.to_datetime(r["first_ts"], unit="s"),
            "severity": "Medium",
            "type": "DNS burst",
            "source": r["src_ip"],
            "detail": f"{int(r['count'])} DNS queries in {window}s",
        })
    return alerts


def run_all_detectors(df):
    alerts = (
        detect_port_scans(df)
        + detect_syn_flood(df)
        + detect_dns_burst(df)
    )
    if not alerts:
        return pd.DataFrame(columns=COLUMNS)
    return pd.DataFrame(alerts, columns=COLUMNS).sort_values("time")