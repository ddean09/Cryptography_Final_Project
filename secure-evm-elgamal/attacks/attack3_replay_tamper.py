# Attack 3: an outsider without voter_4's secret key forges a ballot in
# voter_4's name. The ballot is well formed, but the signature is made up,
# so the server's Check 2 (signature) should reject it.
import socket
import json

ballot = {
    "voter_id": "voter_4",  # Impersonating voter_4
    "ciphers": [[123, 456], [123, 456], [123, 456]],  # Fake values
    "proof": {"bits": [[1, 2, 3, 4]] * 3, "sum": [5, 6]},  # Fake proof
    "signature": [111, 222]  # Forged signature
}

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(('127.0.0.1', 5050))
client.sendall(json.dumps(ballot).encode())
client.shutdown(socket.SHUT_WR)
print(f"[ATTACK 3] Replay/Tamper sent -> {client.recv(65536).decode()}")
client.close()
