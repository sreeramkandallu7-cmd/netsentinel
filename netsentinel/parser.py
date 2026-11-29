from scapy.all import rdpcap, IP, TCP, UDP, ICMP


def parse_pcap(path):
    """Read a pcap file and return a list of packet records (dicts)."""
    records = []
    for pkt in rdpcap(path):
        if IP not in pkt:
            continue

        protocol = "OTHER"
        src_port = None
        dst_port = None
        tcp_flags = None

        if TCP in pkt:
            protocol = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            tcp_flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            protocol = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        elif ICMP in pkt:
            protocol = "ICMP"

        records.append({
            "timestamp": float(pkt.time),
            "src_ip": pkt[IP].src,
            "dst_ip": pkt[IP].dst,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "length": len(pkt),
            "tcp_flags": tcp_flags,
        })
    return records