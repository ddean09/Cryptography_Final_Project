"""
Attack 6: Using the trustees as a decryption oracle (insider: malicious server).

In the old project the trustee decrypted whatever tally.json it was given, so the
server could hand it ONE voter's ballot and learn that vote. Here the attacker
controls the server, including its board-signing key, and builds fake boards
in attacks/_scratch/. Run after the election is closed and tallied.
  a) Board holding only voter_1's ballot            -> refused: below min_ballots
  b) voter_1's ballot padded with copies under other
     voters' IDs (server can't sign as voters)      -> refused: check 2
  c) Real board cut off before the close record     -> refused: election not closed
  d) Valid-looking board with 3 real ballots,
     omitting voters 4 and 5                        -> refused: trustee already
     decrypted a different board for this election (stops overlapping boards being
     subtracted to isolate a vote). The omitted voters' signed receipts also prove
     the board is fake.
"""
import json
import os

from _common import banner, SCRATCH
from crypto_utils import load_ed_key
from election import (
    load_params, read_board, BulletinBoard, BoardError, BOARD_FILE,
)
from trustee import make_shares

params = load_params()
server_key = load_ed_key("keys/server_signing.pem")
real = read_board(BOARD_FILE)
ballots = {e["body"]["voter_id"]: e["body"] for e in real if e["type"] == "ballot"}
banner("ATTACK 6: trustee decryption oracle (malicious server)")


def fake_board(name, bodies, close=True):
    path = os.path.join(SCRATCH, name)
    if os.path.exists(path):
        os.remove(path)
    b = BulletinBoard(path, server_key)
    b.append("open", {"election_id": params["election_id"], "params_sha256": params["_digest"]})
    for body in bodies:
        b.append("ballot", body)
    if close:
        b.append("close", {"ballots": len(bodies)})
    return path


def try_trustee(label, path):
    try:
        make_shares(1, path, out_dir=os.path.join(SCRATCH, "shares"))
        print(f"  {label:<48} -> DECRYPTED (attack worked!)")
    except (BoardError, ValueError) as e:
        print(f"  {label:<48} -> REFUSED: {e}")


v1 = ballots["voter_1"]
try_trustee("a) board with only voter_1's ballot", fake_board("a.jsonl", [v1]))
try_trustee("b) voter_1's ballot copied under 2 other IDs",
            fake_board("b.jsonl", [v1, dict(v1, voter_id="voter_2"), dict(v1, voter_id="voter_3")]))

cut = os.path.join(SCRATCH, "c.jsonl")
with open(cut, "w") as f:
    for e in real[:-1]:
        f.write(json.dumps(e) + "\n")
try_trustee("c) real board without its close record", cut)

subset = [ballots[v] for v in ("voter_1", "voter_2", "voter_3") if v in ballots]
try_trustee("d) 3 genuine ballots, voters 4 & 5 omitted", fake_board("d.jsonl", subset))
