import socket
import json
import threading
from crypto_utils import (
    schnorr_verify, verify_vote_proof, elgamal_homomorphic_add,
    is_group_element, ballot_message,
)

HOST = '127.0.0.1'
PORT = 5050
MAX_BALLOT_BYTES = 1_000_000

with open("election_params.json", "r") as f:
    params = json.load(f)

P, G, Q = params["P"], params["G"], params["Q"]
h = params["h"]
election_id = params["election_id"]
voters = params["voters"]
candidates = params["candidates"]

# Shared state, guarded by state_lock so concurrent ballots can't both pass the
# double-vote check or overwrite each other's tally updates.
state_lock = threading.Lock()
spent_voters = set()
aggregate_tally = [(1, 1)] * len(candidates)  # Identity element for ElGamal mult


def recv_all(conn):
    """Read until the client closes its write side (ballots can exceed one recv)."""
    chunks, total = [], 0
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_BALLOT_BYTES:
            raise ValueError("Ballot too large")
        chunks.append(chunk)
    return b"".join(chunks).decode()


def parse_ballot(data):
    """Strict structural checks before any crypto runs."""
    ballot = json.loads(data)
    if not isinstance(ballot, dict):
        raise ValueError("Malformed ballot")

    v_id = ballot.get("voter_id")
    sig = ballot.get("signature")
    raw_ciphers = ballot.get("ciphers")
    proof = ballot.get("proof")

    if not isinstance(v_id, str):
        raise ValueError("Malformed ballot: voter_id")
    if not (isinstance(sig, list) and len(sig) == 2 and all(isinstance(v, int) for v in sig)):
        raise ValueError("Malformed ballot: signature")
    if not isinstance(raw_ciphers, list) or not all(
        isinstance(c, list) and len(c) == 2 and all(isinstance(v, int) for v in c)
        for c in raw_ciphers
    ):
        raise ValueError("Malformed ballot: ciphers")
    if not isinstance(proof, dict):
        raise ValueError("Malformed ballot: proof")

    return v_id, tuple(sig), [tuple(c) for c in raw_ciphers], proof


def handle_client(conn, addr):
    global aggregate_tally
    try:
        conn.settimeout(10)  # don't let a stalled client hold a thread forever
        data = recv_all(conn)
        if not data:
            return

        v_id, sig, ciphers, proof = parse_ballot(data)
        print(f"\n[SERVER] Received ballot from {v_id}")

        # Check 1: Voter ID in registry
        if v_id not in voters:
            raise ValueError("Check 1 Failed: Unknown voter ID")

        # Check 2: Schnorr signature over (election id, voter id, ciphers, proof)
        msg = ballot_message(election_id, v_id, ciphers, proof)
        if not schnorr_verify(voters[v_id]["pk"], msg, sig):
            raise ValueError("Check 2 Failed: Invalid signature")

        # Check 3: One ciphertext per candidate
        if len(ciphers) != len(candidates):
            raise ValueError(
                f"Check 3 Failed: Expected {len(candidates)} ciphertexts, got {len(ciphers)}")

        # Check 4: Every ciphertext component is a valid subgroup element
        if not all(is_group_element(a) and is_group_element(b) for a, b in ciphers):
            raise ValueError("Check 4 Failed: Ciphertext not in the group")

        # Check 5: ZKP that each entry is 0/1 and the entries sum to exactly 1
        if not verify_vote_proof(h, ciphers, proof, (election_id, v_id)):
            raise ValueError("Check 5 Failed: Invalid ZKP")

        # Check 6 + tally update happen atomically, and only after every
        # check above has passed.
        with state_lock:
            if v_id in spent_voters:
                raise ValueError("Check 6 Failed: Voter has already voted")
            spent_voters.add(v_id)
            aggregate_tally = [
                elgamal_homomorphic_add(aggregate_tally[i], ciphers[i])
                for i in range(len(candidates))
            ]

        print(f"[SERVER] Ballot ACCEPTED from {v_id}. Tally updated.")
        conn.sendall(b"ACCEPTED")

    except Exception as e:
        print(f"[SERVER] REJECTED: {e}")
        try:
            conn.sendall(f"REJECTED: {e}".encode())
        except OSError:
            pass
    finally:
        conn.close()


def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"[*] Election Server listening on {HOST}:{PORT}")
    print("[*] Press Ctrl+C to stop and view the final aggregate ciphertext.\n")

    try:
        while True:
            conn, addr = server.accept()
            threading.Thread(target=handle_client, args=(conn, addr)).start()
    except KeyboardInterrupt:
        print("\n[SERVER] Election closed.")
        with state_lock:
            final = list(aggregate_tally)
        print("[SERVER] Final Aggregate Ciphertexts (send to Trustee to decrypt):")
        print(final)
        with open("tally.json", "w") as f:
            json.dump(final, f)


if __name__ == "__main__":
    start_server()
