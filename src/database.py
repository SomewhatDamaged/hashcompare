import asyncio
from datetime import datetime, timezone
import json
import sqlite3

CONN: sqlite3.Connection|None = None
CURRENT_TS = None
REFRESH_LOCK = asyncio.Lock()

def now_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat()

def build_db(records) -> sqlite3.Connection:
    conn = sqlite3.connect(':memory:')
    conn.create_function("HAMMING", 3, hamming)
    conn.execute('''CREATE TABLE IF NOT EXISTS hashes (phash STRING(64,64) PRIMARY KEY, x INTEGER, y INTEGER)''')
    conn.executemany(
        """INSERT INTO hashes VALUES (?, ?, ?)""",
        [(r["phash"], r["dimensions"][0], r["dimensions"][1]) for r in records]
    )
    conn.commit()
    return conn

async def initialize_db(kv):
    global CONN, CURRENT_TS
    global REFRESH_LOCK
    latest_ts = await kv.get("data_timestamp", type="text")
    if not latest_ts:
        latest_ts = CURRENT_TS or now_rfc3339()
    if CONN is not None and latest_ts == CURRENT_TS:
        return

    async with REFRESH_LOCK:
        if CONN is not None and latest_ts == CURRENT_TS:
            return

        raw_json = await kv.get("phashes_and_dimensions", type="text")
        if not raw_json:
            return

        new_conn = build_db(json.loads(raw_json))
        if CONN is not None:
            CONN.close()

        CONN = new_conn
        CURRENT_TS = latest_ts

def hamming_phash(phash, distance) -> list:
    global CONN
    if CONN is None:
        return []
    database = CONN.cursor()
    database.execute(
        "SELECT * FROM hashes WHERE HAMMING(phash,?,?)",
        (phash, distance)
    )
    data = database.fetchall()
    if not data:
        return []
    output = []
    for datum in data:
        temp = {"phash": datum[0], "dimensions": [datum[1], datum[2]], "distance": calculate_distance(phash, datum[0])}
        output.append(temp)
    return output

def get_phash(phash) -> dict|None:
    global CONN
    if CONN is None:
        return {}
    database = CONN.cursor()
    database.execute(
        "SELECT * FROM hashes WHERE phash=?",
        (phash,)
    )
    data = database.fetchone()
    if not data:
        return {}
    return {"phash": data[0], "x": data[1], "y": data[2]}

def get_all_phashes() -> list:
    global CONN
    if CONN is None:
        return []
    database = CONN.cursor()
    database.execute(
        "SELECT phash FROM hashes"
    )
    data = database.fetchall()
    return list(data)


def hamming(s1: str, s2: str, distance: int = 4):
    return calculate_distance(s1, s2) <= distance

def calculate_distance(s1: str, s2: str):
    assert len(s1) == len(s2)
    return bin(int(s1, 16) ^ int(s2, 16)).count("1")