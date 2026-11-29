import sys

from scapy.all import sniff

from netsentinel.parser import packet_to_record
from netsentinel.storage import get_connection, save_packets


def main():
    seconds = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    records = []

    def handle(pkt):
        record = packet_to_record(pkt)
        if record:
            records.append(record)

    print(f"Capturing for {seconds} seconds...")
    try:
        sniff(prn=handle, store=False, timeout=seconds)
    except KeyboardInterrupt:
        pass

    conn = get_connection()
    conn.execute("DELETE FROM packets")
    save_packets(conn, records)
    print(f"Saved {len(records)} packets to netsentinel.db")


main()