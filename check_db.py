import sqlite3

conn = sqlite3.connect("netsentinel.db")
print("Total packets:", conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0])

print("\nDistinct destination ports per source -> destination:")
rows = conn.execute("""
    SELECT src_ip, dst_ip,
           COUNT(DISTINCT dst_port) AS ports,
           COUNT(*) AS packets,
           ROUND(MAX(timestamp) - MIN(timestamp), 1) AS seconds
    FROM packets
    WHERE protocol = 'TCP'
    GROUP BY src_ip, dst_ip
    ORDER BY ports DESC
    LIMIT 5
""")
for row in rows:
    print(" ", row)