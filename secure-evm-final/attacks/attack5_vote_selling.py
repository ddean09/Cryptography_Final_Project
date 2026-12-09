"""
Attack 5: Vote selling / coercion receipts (privacy against the voter's will).

voter_5 wants to SELL their vote and needs to prove to a buyer how they voted.
  a) "Transparent" ballot with randomness r = 0. c1 is then the identity point,
     so anyone can read the vote. Rejected by check 4 (identity is not allowed).
  b) Hide a receipt in an extra ballot field                     -> check 0
  c) Hide a receipt inside the proof object                      -> check 5
  d) Keep the encryption randomness r as a receipt. The buyer
     re-encrypts the claimed vote with r and compares it to the public board.
     THIS SUCCEEDS. It is inherent to plain ElGamal voting (Helios has the same
     limitation). Real defenses: re-randomization by the voting server with a
     proof, JCJ/Civitas-style fake credentials, revoting (Estonia), or voting in
     person. See README.
"""
from _common import banner, outcome
from crypto_utils import ballot_message, ed_sign, load_ed_key, encrypt, ct_hex
from election import load_params, read_board, BOARD_FILE
from voter import build_ballot, submit

params = load_params()
h, eid, v_id = params["_h"], params["election_id"], "voter_5"
sk = load_ed_key(f"keys/{v_id}.pem")
CHOICE = 2  # Carol
banner("ATTACK 5: vote selling (voter_5 sells a vote for Carol)")

transparent, _ = build_ballot(params, v_id, CHOICE, sk, randomness=[0, 0, 0])
outcome("a) transparent ballot (r = 0)", submit(transparent))

b, _ = build_ballot(params, v_id, CHOICE, sk)
outcome("b) extra 'receipt' field in ballot", submit(dict(b, receipt="paid-by-buyer-42")))

b, _ = build_ballot(params, v_id, CHOICE, sk)
b["proof"] = dict(b["proof"], note="Carol")
b["signature"] = ed_sign(sk, ballot_message(eid, v_id, b["ciphers"], b["proof"]))
outcome("c) receipt hidden inside the proof", submit(b))

ballot, r = build_ballot(params, v_id, CHOICE, sk)
outcome("d) honest-looking ballot; seller keeps r", submit(ballot))

# --- The buyer's side: only public data plus the r the seller hands over ---
entry = next(e for e in read_board(BOARD_FILE)
             if e["type"] == "ballot" and e["body"]["voter_id"] == v_id)
expected = [ct_hex(encrypt(h, 1 if i == CHOICE else 0, ri)[0]) for i, ri in enumerate(r)]
convinced = expected == entry["body"]["ciphers"]
print(f"\n  Buyer re-encrypts 'Carol' with the seller's r and compares to board entry "
      f"#{entry['index']}: {'MATCH: buyer is convinced, sale succeeds' if convinced else 'no match'}")
print("  -> Known limitation: plain ElGamal ballots are not receipt-free.")
