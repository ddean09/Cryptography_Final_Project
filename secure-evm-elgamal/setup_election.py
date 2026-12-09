import json
import os
import secrets
from crypto_utils import schnorr_keygen, P, G, Q

KEY_DIR = "keys"


def setup():
    # Trustee secret key x
    x = secrets.randbelow(Q - 1) + 1
    h = pow(G, x, P)

    os.makedirs(KEY_DIR, exist_ok=True)

    # Public registry only holds voter PUBLIC keys. Each voter's secret key is
    # written to its own file under keys/ (gitignored) and handed to that voter.
    voters = {}
    for i in range(1, 6):
        v_id = f"voter_{i}"
        sk, pk = schnorr_keygen()
        voters[v_id] = {"pk": pk}
        key_path = os.path.join(KEY_DIR, f"{v_id}.json")
        with open(key_path, "w") as f:
            json.dump({"voter_id": v_id, "sk": sk}, f, indent=4)
        os.chmod(key_path, 0o600)

    params = {
        "P": P, "G": G, "Q": Q, "h": h,
        "election_id": secrets.token_hex(16),
        "voters": voters,
        "candidates": ["Alice", "Bob", "Carol"]
    }

    with open("election_params.json", "w") as f:
        json.dump(params, f, indent=4)

    print("[+] Public election parameters saved to election_params.json")
    print(f"[+] Voter secret keys saved to {KEY_DIR}/<voter_id>.json (do not share or commit)")
    print(f"[+] Trustee secret key x: {x} (Keep this safe!)")


if __name__ == "__main__":
    setup()
