"""
Attack 3: Forgery, replay, tampering and ballot copying (active attacker).

The bulletin board is public, so the attacker can read voter_1's accepted ballot
from it. Run this after voter_1 has voted.
  a) Forge a ballot for voter_4 with a made-up signature            -> check 2
  b) Impersonate voter_4 by signing with the attacker's own key      -> check 2
  c) Unregistered voter                                              -> check 1
  d) Replay voter_1's ballot unchanged                               -> check 6
  e) Vote flip via ElGamal malleability: subtract G from Alice's
     ciphertext and add it to Bob's, keeping voter_1's ID            -> check 2
  f) Ballot copying (Cortier-Smyth): voter_4 copies voter_1's
     ciphertexts + proof and signs them with voter_4's real key      -> check 5
     (the proof's hash includes voter_1's ID, so it fails for voter_4).
     If the copy were accepted, voter_1's choice would count twice, and comparing
     the tally would reveal how voter_1 voted.
"""
import copy

from _common import banner, outcome
from crypto_utils import ballot_message, ed_sign, load_ed_key, new_ed_key
from ec_group import Point, G
from election import load_params, read_board, BOARD_FILE
from voter import build_ballot, submit

params = load_params()
eid = params["election_id"]
banner("ATTACK 3: forgery / replay / tamper / copy")

ballot, _ = build_ballot(params, "voter_4", 1, new_ed_key())   # signed with a key that isn't voter_4's
forged = dict(ballot, signature="11" * 64)
outcome("a) forged signature for voter_4", submit(forged))
outcome("b) impersonation (attacker's own key)", submit(ballot))
outcome("c) unregistered voter_99", submit(dict(ballot, voter_id="voter_99")))

entries = [e for e in read_board(BOARD_FILE) if e["type"] == "ballot" and e["body"]["voter_id"] == "voter_1"]
if not entries:
    print("  (voter_1 has not voted yet: run voter_1 first for d-f)")
else:
    v1 = entries[0]["body"]
    outcome("d) replay voter_1's ballot from the board", submit(v1))

    flipped = copy.deepcopy(v1)
    a0, b0 = flipped["ciphers"][0]
    a1, b1 = flipped["ciphers"][1]
    flipped["ciphers"][0] = [a0, (Point.from_hex(b0) - G).hex()]
    flipped["ciphers"][1] = [a1, (Point.from_hex(b1) + G).hex()]
    outcome("e) vote flip via malleability (Alice->Bob)", submit(flipped))

    sk4 = load_ed_key("keys/voter_4.pem")
    copied = {"voter_id": "voter_4", "ciphers": v1["ciphers"], "proof": v1["proof"]}
    copied["signature"] = ed_sign(sk4, ballot_message(eid, "voter_4", v1["ciphers"], v1["proof"]))
    outcome("f) voter_4 copies voter_1's ballot", submit(copied))
