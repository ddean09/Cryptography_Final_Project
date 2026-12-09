"""Combine trustee shares (any `threshold` valid ones) into the final result."""
import json

from election import (
    load_params, verify_board, check_share_file, combine_shares, load_share_files, RESULTS_FILE,
)


def run_tally():
    params = load_params()
    board = verify_board(params, require_closed=True)
    valid = {}
    for name, share in load_share_files():
        try:
            valid[share["trustee_id"]] = check_share_file(params, board, share)
            print(f"[TALLY] {name}: proof OK")
        except (ValueError, KeyError) as e:
            print(f"[TALLY] {name}: IGNORED ({e})")
    counts, used = combine_shares(params, board, valid)
    result = {"election_id": params["election_id"], "board_head": board["head"],
              "ballots_counted": len(board["ballots"]), "trustees_used": used, "counts": counts}
    with open(RESULTS_FILE, "w") as f:
        json.dump(result, f, indent=2)

    print(f"\n--- Final results ({len(board['ballots'])} ballots, trustees {used}) ---")
    for cand, n in counts.items():
        print(f"{cand:<6} {n} vote{'s' if n != 1 else ''}")
    return result


if __name__ == "__main__":
    run_tally()
