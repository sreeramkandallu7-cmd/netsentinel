from scapy.all import IP, TCP, wrpcap

packets = []
t0 = 1_700_000_000.0

for i in range(200):
    p = IP(src="192.168.1.2", dst="93.184.216.34") / TCP(
        sport=50000 + i % 50, dport=443, flags="A"
    )
    p.time = t0 + i * 0.05
    packets.append(p)

t_scan = t0 + 3
for port in range(1, 151):
    p = IP(src="10.0.0.99", dst="192.168.1.2") / TCP(
        sport=40000, dport=port, flags="S"
    )
    p.time = t_scan + port * 0.03
    packets.append(p)

packets.sort(key=lambda p: p.time)
wrpcap("data/port_scan_test.pcap", packets)
print(f"Wrote {len(packets)} packets to data/port_scan_test.pcap")