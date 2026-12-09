"""
Election server: TLS 1.3, validates every ballot (checks 0-6), appends accepted
ballots to the signed, hash-chained bulletin board, and returns that signed board
entry to the voter as a receipt. It never decrypts anything, and there is no
tally.json for anyone to tamper with: trustees recompute the tally from the board.

Stop with Ctrl+C or SIGTERM: the server then appends a signed 'close' record.
"""
import argparse
import json
import signal
import socket
import ssl
import struct
import threading
import time

from crypto_utils import load_ed_key
from election import (
    load_params, validate_ballot, BallotError, BulletinBoard, BOARD_FILE,
)

HOST = "127.0.0.1"
PORT = 5050
MAX_FRAME = 200_000       # bytes
CONN_DEADLINE = 15        # seconds for one whole connection (anti-slowloris)
MAX_CONNECTIONS = 32

params = load_params()
board = BulletinBoard(BOARD_FILE, load_ed_key("keys/server_signing.pem"))
state_lock = threading.Lock()
conn_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
spent_voters = {e["body"]["voter_id"] for e in board.entries if e["type"] == "ballot"}
closed = any(e["type"] == "close" for e in board.entries)


def recv_exact(conn, n, deadline):
    buf = b""
    while len(buf) < n:
        if time.monotonic() > deadline:
            raise TimeoutError("client too slow")
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("client disconnected")
        buf += chunk
    return buf


def read_frame(conn, deadline):
    (length,) = struct.unpack(">I", recv_exact(conn, 4, deadline))
    if length > MAX_FRAME:
        raise BallotError("Ballot too large")
    return recv_exact(conn, length, deadline)


def send_frame(conn, obj):
    data = json.dumps(obj).encode()
    conn.sendall(struct.pack(">I", len(data)) + data)


def handle_client(conn):
    try:
        deadline = time.monotonic() + CONN_DEADLINE
        conn.settimeout(5)
        conn.do_handshake()
        try:
            ballot = json.loads(read_frame(conn, deadline))
            v_id, _ = validate_ballot(params, ballot)                # checks 0-5
            with state_lock:                                         # check 6 + append, atomically
                if closed:
                    raise BallotError("Election is closed")
                if v_id in spent_voters:
                    raise BallotError("Check 6 Failed: voter has already voted")
                receipt = board.append("ballot", ballot)
                spent_voters.add(v_id)
            print(f"[SERVER] ACCEPTED ballot from {v_id} (board entry {receipt['index']})")
            send_frame(conn, {"status": "ACCEPTED", "receipt": receipt})
        except (BallotError, ValueError) as e:
            print(f"[SERVER] REJECTED: {e}")
            send_frame(conn, {"status": "REJECTED", "reason": str(e)})
    except (ssl.SSLError, OSError, ConnectionError, TimeoutError) as e:
        print(f"[SERVER] connection dropped: {type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        finally:
            conn_slots.release()


def close_election():
    global closed
    with state_lock:
        if not closed:
            board.append("close", {"ballots": len(spent_voters)})
            closed = True
    print(f"\n[SERVER] Election closed with {len(spent_voters)} ballots. "
          f"Board head: {board.head[:16]}...")


def start_server(port):
    if closed:
        print("[SERVER] This election is already closed.")
        return
    if not board.entries:
        board.append("open", {"election_id": params["election_id"],
                              "params_sha256": params["_digest"]})

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain("keys/server_tls_cert.pem", "keys/server_tls_key.pem")

    def on_sigterm(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_sigterm)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, port))
    srv.listen()
    print(f"[*] Election server (TLS 1.3) listening on {HOST}:{port}")
    print("[*] Ctrl+C closes the election and seals the bulletin board.\n", flush=True)
    try:
        while True:
            raw, _ = srv.accept()
            if not conn_slots.acquire(blocking=False):
                raw.close()  # too many concurrent clients
                continue
            conn = ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()
    except KeyboardInterrupt:
        close_election()
    finally:
        srv.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=PORT)
    start_server(ap.parse_args().port)
