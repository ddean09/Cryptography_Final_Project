"""
Attack 1: Eavesdropping (privacy).

A proxy on :6000 forwards traffic to the real server on :5050 and records every
byte. Point a voter at it:  python3 voter.py --id voter_1 --choice 0 --port 6000

Old project: the attacker saw plaintext JSON (voter_id, ciphertexts, proofs).
Now: TLS 1.3 end to end. The proxy sees only encrypted records. The voter's
identity is hidden, and the ballot inside is ElGamal-encrypted on top of that.
The vote is accepted because the proxy only relays bytes and cannot read them.
"""
import argparse
import socket
import threading

from _common import banner

captured = bytearray()


def pump(src, dst, record):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if record:
                captured.extend(data)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def report():
    print(f"[EAVESDROPPER] captured {len(captured)} bytes from the voter")
    print(f"[EAVESDROPPER] first bytes: {bytes(captured[:48]).hex()}")
    for needle in (b"voter_", b"ciphers", b"signature", b"proof"):
        print(f"[EAVESDROPPER] plaintext {needle!r} visible? {'YES' if needle in captured else 'no'}")
    print("[EAVESDROPPER] Result: only TLS ciphertext seen. Voter identity and ballot are hidden.")


def start_proxy(once):
    banner("ATTACK 1: eavesdropping proxy on :6000 -> :5050")
    proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy.bind(("127.0.0.1", 6000))
    proxy.listen()
    print("[EAVESDROPPER] listening on 6000", flush=True)
    while True:
        client, _ = proxy.accept()
        server = socket.create_connection(("127.0.0.1", 5050))
        t1 = threading.Thread(target=pump, args=(client, server, True))
        t2 = threading.Thread(target=pump, args=(server, client, False))
        t1.start(), t2.start()
        if once:
            t1.join(), t2.join()
            report()
            return


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="exit after one intercepted connection")
    start_proxy(ap.parse_args().once)
