import sys
from collections import Counter
from scapy.all import rdpcap, IP, TCP, UDP

packets = rdpcap(sys.argv[1])
protocols = Counter()
src_ips = Counter()
dst_ports = Counter()

for pkt in packets:
    if IP not in pkt:
        continue
    src_ips[pkt[IP].src] += 1
    if TCP in pkt:
        protocols["TCP"] += 1
        dst_ports[pkt[TCP].dport] += 1
    elif UDP in pkt:
        protocols["UDP"] += 1
        dst_ports[pkt[UDP].dport] += 1
    else:
        protocols["Other"] += 1

print(f"Total packets: {len(packets)}")
print("Protocols:", dict(protocols))
print("Top 5 source IPs:", src_ips.most_common(5))
print("Top 5 destination ports:", dst_ports.most_common(5))