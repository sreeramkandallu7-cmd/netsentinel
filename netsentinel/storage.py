import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL,
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    length INTEGER,
    tcp_flags TEXT
)
"""

INSERT = """
INSERT INTO packets
(timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, tcp_flags)
VALUES
(:timestamp, :src_ip, :dst_ip, :protocol, :src_port, :dst_port, :length, :tcp_flags)
"""


def get_connection(db_path="netsentinel.db"):
    conn = sqlite3.connect(db_path)
    conn.execute(SCHEMA)
    return conn


def save_packets(conn, records):
    conn.executemany(INSERT, records)
    conn.commit()