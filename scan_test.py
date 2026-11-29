import ipaddress
import subprocess
import sys
import threading

from scapy.all import conf, sniff

from netsentinel.parser import packet_to_record
from netsentinel.storage import get_connection, save_packets

TARGET = sys.argv[1] if len(sys.argv) > 1 else "192.168.0.1"

if not ipaddress.ip_address(TARGET).is_private:
    print("Refusing to scan a public address. Use your own home network only.")
    sys.exit(1)

records = []


def handle(pkt):
    record = packet_to_record(pkt)
    if record:
        records.append(record)


def run_scan():
    print(f"Starting nmap scan of {TARGET}...")
    subprocess.run(["nmap", "-F", TARGET])
    print("Scan finished.")


print(f"Capturing on: {conf.iface}")
threading.Timer(5, run_scan).start()
sniff(prn=handle, store=False, timeout=25)

conn = get_connection()
conn.execute("DELETE FROM packets")
save_packets(conn, records)
print(f"Saved {len(records)} packets")

row = conn.execute(
    "SELECT COUNT(*), COUNT(DISTINCT dst_port) FROM packets WHERE dst_ip = ?",
    (TARGET,),
).fetchone()
print(f"Packets sent to {TARGET}: {row[0]}, distinct ports: {row[1]}")