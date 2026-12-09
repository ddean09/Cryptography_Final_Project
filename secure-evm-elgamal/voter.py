import socket
import json
import argparse
from crypto_utils import schnorr_sign, generate_vote_proof, ballot_message


def load_secret_key(v_id):
    with open(f"keys/{v_id}.json", "r") as f:
        return json.load(f)["sk"]


def cast_vote(v_id, candidate_idx, port):
    with open("election_params.json", "r") as f:
        params = json.load(f)

    pk = params["h"]
    election_id = params["election_id"]
    sk = load_secret_key(v_id)
    num_candidates = len(params["candidates"])

    # 1. Encrypt vote and prove it is a valid one-hot vector
    context = (election_id, v_id)
    ciphers, proof = generate_vote_proof(pk, num_candidates, candidate_idx, context)

    # 2. Sign the whole ballot (election id, voter id, ciphertexts, proof)
    sig = schnorr_sign(sk, ballot_message(election_id, v_id, ciphers, proof))

    # 3. Prepare payload
    ballot = {
        "voter_id": v_id,
        "ciphers": ciphers,
        "proof": proof,
        "signature": sig
    }

    # 4. Send to server
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(('127.0.0.1', port))
        client.sendall(json.dumps(ballot).encode())
        client.shutdown(socket.SHUT_WR)

        response = client.recv(65536).decode()
        print(f"[{v_id}] Vote for {params['candidates'][candidate_idx]} -> {response}")
        client.close()
    except ConnectionRefusedError:
        print(f"[{v_id}] ERROR: Server is not running on port {port}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--id", required=True, help="Voter ID (e.g., voter_1)")
    parser.add_argument("--choice", type=int, required=True, help="0=Alice, 1=Bob, 2=Carol")
    parser.add_argument("--port", type=int, default=5050, help="Port to connect to")
    args = parser.parse_args()

    cast_vote(args.id, args.choice, args.port)
