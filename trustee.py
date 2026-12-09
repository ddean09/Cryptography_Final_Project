"""
Trustee: publishes a partial decryption of the FINAL tally, with a proof.

  python3 trustee.py --id 1

The trustee does not take a ciphertext from anyone. It re-verifies the whole
signed bulletin board itself, requires that the election is closed with at least
`min_ballots` ballots, recomputes the aggregate, and only then decrypts. That
closes the "trustee as decryption oracle" attack. Each share comes with a
Chaum-Pedersen proof that it used the same secret as its public verification key.
"""
import argparse
import json
import os

from crypto_utils import dleq_prove, ct_hex
from ec_group import G
from election import (
    load_params, verify_board, verification_key, decrypt_context, BOARD_FILE, SHARES_DIR,
    BoardError,
)


def make_shares(trustee_id, board_path=BOARD_FILE, out_dir=SHARES_DIR):
    params = load_params()
    key_path = f"trustees/trustee_{trustee_id}.json"
    with open(key_path) as f:
        key_file = json.load(f)
    xj = key_file["share"]
    Xj = verification_key(params, trustee_id)
    if xj * G != Xj:
        raise RuntimeError("my key share does not match my public verification key")

    board = verify_board(params, board_path, require_closed=True)
    if len(board["ballots"]) < params["min_ballots"]:
        raise BoardError(f"only {len(board['ballots'])} ballot(s); refusing to decrypt a tally "
                         f"smaller than {params['min_ballots']} (it would expose individual votes)")
    # Decrypt at most ONE board per election. Otherwise a malicious server could
    # submit overlapping boards ({1,2,3} then {2,3,4}) and subtract the results
    # to isolate individual votes.
    done = key_file.get("decrypted_board_head")
    if done and done != board["head"]:
        raise BoardError(f"already decrypted a different board for this election "
                         f"({done[:16]}...); refusing a second one")
    key_file["decrypted_board_head"] = board["head"]
    fd = os.open(key_path, os.O_WRONLY | os.O_TRUNC)
    with os.fdopen(fd, "w") as f:
        json.dump(key_file, f, indent=2)

    shares = []
    for k, (A, _) in enumerate(board["tally"]):
        D = xj * A
        proof = dleq_prove("decrypt", G, Xj, A, D, xj, decrypt_context(params, board["head"], trustee_id, k))
        shares.append({"D": D.hex(), "proof": proof})

    out = {"trustee_id": trustee_id, "board_head": board["head"],
           "tally": [ct_hex(c) for c in board["tally"]], "shares": shares}
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"trustee_{trustee_id}.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
    return path, len(board["ballots"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", type=int, required=True)
    ap.add_argument("--board", default=BOARD_FILE)
    a = ap.parse_args()
    try:
        path, n = make_shares(a.id, a.board)
        print(f"[TRUSTEE {a.id}] Board verified ({n} ballots). Decryption share + proof -> {path}")
    except (BoardError, ValueError) as e:
        print(f"[TRUSTEE {a.id}] REFUSED: {e}")
