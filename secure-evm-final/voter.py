"""
Voting client.

  python3 voter.py --id voter_1 --choice 0           cast a vote (0=Alice 1=Bob 2=Carol)
  python3 voter.py --id voter_1 --choice 0 --audit   Benaloh challenge: build a ballot,
                                                     then open it to check the client
                                                     encrypted what you chose. Not cast.

The client checks the server's TLS certificate against public/ca_cert.pem, and
checks that the signed receipt really contains its own ballot. It saves the
receipt to receipts/<voter>.json so `verify.py --receipt` can later confirm
the ballot is on the public board.
"""
import argparse
import json
import socket
import ssl
import struct

from crypto_utils import make_vote, ballot_message, ed_sign, load_ed_key, ct_hex, encrypt
from election import load_params, check_entry_signature, CA_CERT

PORT = 5050


def build_ballot(params, v_id, choice, sk=None, randomness=None):
    if sk is None:
        sk = load_ed_key(f"keys/{v_id}.pem")
    cts, proof, r = make_vote(params["_h"], len(params["candidates"]), choice,
                              (params["election_id"], v_id), randomness)
    cipher_hex = [ct_hex(c) for c in cts]
    sig = ed_sign(sk, ballot_message(params["election_id"], v_id, cipher_hex, proof))
    return {"voter_id": v_id, "ciphers": cipher_hex, "proof": proof, "signature": sig}, r


def submit(ballot, port=PORT, cafile=CA_CERT):
    """Send over TLS 1.3, pinned to the election CA. Returns the server's reply."""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            data = json.dumps(ballot).encode()
            s.sendall(struct.pack(">I", len(data)) + data)
            hdr = b""
            while len(hdr) < 4:
                chunk = s.recv(4 - len(hdr))
                if not chunk:
                    raise ConnectionError("server closed connection")
                hdr += chunk
            (n,) = struct.unpack(">I", hdr)
            body = b""
            while len(body) < n:
                chunk = s.recv(n - len(body))
                if not chunk:
                    raise ConnectionError("server closed connection")
                body += chunk
    return json.loads(body)


def verify_receipt(params, ballot, receipt):
    if not isinstance(receipt, dict) or receipt.get("type") != "ballot":
        return False, "not a ballot receipt"
    if receipt.get("body") != ballot:
        return False, "receipt does not contain my ballot"
    if not check_entry_signature(params, receipt):
        return False, "receipt is not signed by the election server"
    return True, f"board entry #{receipt['index']}, hash {receipt['hash'][:16]}..."


def cast_vote(v_id, choice, port=PORT):
    params = load_params()
    ballot, _ = build_ballot(params, v_id, choice)
    name = params["candidates"][choice]
    try:
        reply = submit(ballot, port)
    except ssl.SSLCertVerificationError as e:
        print(f"[{v_id}] TLS CERTIFICATE REJECTED ({e.verify_message}): possible "
              "man-in-the-middle. Ballot NOT sent.")
        return None
    except (ConnectionRefusedError, ConnectionError, socket.timeout) as e:
        print(f"[{v_id}] ERROR: could not reach the server on port {port} ({e})")
        return None

    if reply.get("status") != "ACCEPTED":
        print(f"[{v_id}] Vote for {name} -> REJECTED: {reply.get('reason')}")
        return reply
    ok, why = verify_receipt(params, ballot, reply.get("receipt"))
    if not ok:
        print(f"[{v_id}] Server said ACCEPTED but the receipt is INVALID ({why}). "
              "Do not trust that the vote was recorded.")
        return reply
    with open(f"receipts/{v_id}.json", "w") as f:
        json.dump(reply["receipt"], f, indent=2)
    print(f"[{v_id}] Vote for {name} -> ACCEPTED, receipt verified ({why})")
    return reply


def audit(v_id, choice):
    """Benaloh cast-or-audit: catches a voting client that encrypts the wrong
    choice. The opened ballot reveals the vote, so it must never be cast."""
    params = load_params()
    ballot, r = build_ballot(params, v_id, choice)
    print(f"[{v_id}] AUDIT: ballot built for {params['candidates'][choice]}. Opening it...")
    h = params["_h"]
    for i, (cand, c, ri) in enumerate(zip(params["candidates"], ballot["ciphers"], r)):
        m = 1 if i == choice else 0
        matches = ct_hex(encrypt(h, m, ri)[0]) == c
        print(f"    {cand:<6} r={hex(ri)[:14]}...  re-encrypts to {m}: "
              f"{'OK' if matches else 'MISMATCH (client is cheating!)'}")
    print(f"[{v_id}] Audited ballot discarded. Build a fresh one to actually vote.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True, help="Voter ID (e.g., voter_1)")
    ap.add_argument("--choice", type=int, required=True, help="0=Alice, 1=Bob, 2=Carol")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--audit", action="store_true", help="Benaloh challenge instead of voting")
    a = ap.parse_args()
    audit(a.id, a.choice) if a.audit else cast_vote(a.id, a.choice, a.port)
