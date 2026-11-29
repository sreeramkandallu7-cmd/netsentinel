import sys

from netsentinel.parser import parse_pcap
from netsentinel.storage import get_connection, save_packets


def main():
    if len(sys.argv) < 2:
        print("Usage: python load_pcap.py data/yourfile.cap")
        return

    records = parse_pcap(sys.argv[1])
    conn = get_connection()
    conn.execute("DELETE FROM packets")
    save_packets(conn, records)

    total = conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    print(f"Saved {total} packets to netsentinel.db")

    print("\nPackets per protocol:")
    for row in conn.execute(
        "SELECT protocol, COUNT(*) FROM packets GROUP BY protocol ORDER BY 2 DESC"
    ):
        print(" ", row)

    print("\nTop 5 talkers:")
    for row in conn.execute(
        "SELECT src_ip, COUNT(*) FROM packets GROUP BY src_ip ORDER BY 2 DESC LIMIT 5"
    ):
        print(" ", row)


main()