"""
Public verifier. Anyone can run it using only public files.

  python3 verify.py                              universal verification
  python3 verify.py --receipt receipts/voter_1.json   "is my ballot on the board?"
"""
import argparse
import json
import sys

from election import (
    load_params, verify_board, verify_dkg, check_share_file, combine_shares,
    load_share_files, read_board, check_entry_signature, BOARD_FILE, RESULTS_FILE,
)


def universal():
    params = load_params()
    ok = True

    def step(label, fn):
        nonlocal ok
        try:
            detail = fn()
            print(f"  [PASS] {label}{': ' + detail if detail else ''}")
            return True
        except Exception as e:  # report every failure, keep going
            ok = False
            print(f"  [FAIL] {label}: {e}")
            return False

    def dkg():
        if not verify_dkg(params):
            raise ValueError("public key / verification keys do not match the DKG transcript")
        t = params["trustees"]
        return f"{t['threshold']}-of-{t['n']} trustees, proofs of knowledge OK"

    board = {}

    def brd():
        board.update(verify_board(params, require_closed=True))
        return f"{len(board['ballots'])} ballots, every signature + ZK proof re-checked"

    shares = {}

    def shr():
        for name, s in load_share_files():
            shares[s["trustee_id"]] = check_share_file(params, board, s)
        return f"{len(shares)} trustee shares with valid decryption proofs"

    def res():
        counts, _ = combine_shares(params, board, shares)
        with open(RESULTS_FILE) as f:
            published = json.load(f)
        if published["counts"] != counts or published["board_head"] != board["head"]:
            raise ValueError(f"published result {published['counts']} != recomputed {counts}")
        return str(counts)

    print("Universal verification")
    step("Trustee key generation (DKG) transcript", dkg)
    step("Bulletin board hash chain, server signatures, ballots", brd) and \
        step("Decryption shares", shr) and step("Published result matches", res)
    print("RESULT:", "VERIFIED" if ok else "NOT VERIFIED")
    return ok


def check_receipt(path):
    params = load_params()
    with open(path) as f:
        receipt = json.load(f)
    if not check_entry_signature(params, receipt):
        print("Receipt signature INVALID")
        return False
    entries = read_board(BOARD_FILE)
    i = receipt["index"]
    if i < len(entries) and entries[i]["hash"] == receipt["hash"]:
        try:
            verify_board(params, require_closed=False)
        except Exception as e:
            print(f"Ballot is on the board at #{i}, but the board itself is invalid: {e}")
            return False
        print(f"Ballot of {receipt['body']['voter_id']} is on the public board at entry #{i}.")
        return True
    print(f"Ballot NOT found on the board at entry #{i}. The server dropped or replaced it. "
          "The signed receipt is proof of this.")
    return False


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt")
    a = ap.parse_args()
    sys.exit(0 if (check_receipt(a.receipt) if a.receipt else universal()) else 1)
