# Attack 2: a registered voter (voter_3, using their own key) tries to inflate
# their vote by encrypting 10 for Alice instead of 1.
#
# They can sign anything they like with their own key, but they cannot produce
# a valid zero-knowledge proof for a non-0/1 value. So they take an honest
# proof for [1, 0, 0] and swap Alice's ciphertext for an encryption of 10.
# The server's Check 5 (ZKP) should reject it.
import socket
import json
import sys
import os

# Tell Python to also look in the parent directory for crypto_utils
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from crypto_utils import elgamal_encrypt, schnorr_sign, generate_vote_proof, ballot_message

# Load params from the main folder
with open("election_params.json", "r") as f:
    params = json.load(f)

pk = params["h"]
election_id = params["election_id"]
v_id = "voter_3"
with open(f"keys/{v_id}.json", "r") as f:
    sk = json.load(f)["sk"]

# Honest ballot for Alice, then tamper with the Alice entry
ciphers, proof = generate_vote_proof(pk, len(params["candidates"]), 0, (election_id, v_id))
ciphers[0], _ = elgamal_encrypt(pk, 10)  # Malicious weight inflation: 10 votes for Alice

sig = schnorr_sign(sk, ballot_message(election_id, v_id, ciphers, proof))
ballot = {"voter_id": v_id, "ciphers": ciphers, "proof": proof, "signature": sig}

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(('127.0.0.1', 5050))
client.sendall(json.dumps(ballot).encode())
client.shutdown(socket.SHUT_WR)
print(f"[ATTACK 2] Malicious ballot sent -> {client.recv(65536).decode()}")
client.close()
