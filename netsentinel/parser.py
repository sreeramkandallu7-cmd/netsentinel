from scapy.all import rdpcap, IP, TCP, UDP, ICMP


def packet_to_record(pkt):
    """Turn one Scapy packet into a dict, or None if it has no IP layer."""
    if IP not in pkt:
        return None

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

    return {
        "timestamp": float(pkt.time),
        "src_ip": pkt[IP].src,
        "dst_ip": pkt[IP].dst,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": len(pkt),
        "tcp_flags": tcp_flags,
    }


def parse_pcap(path):
    """Read a pcap file and return a list of packet records."""
    records = []
    for pkt in rdpcap(path):
        record = packet_to_record(pkt)
        if record:
            records.append(record)
    return records