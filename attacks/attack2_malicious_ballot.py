"""
Attack 2: Malicious voter / terminal (integrity).

voter_3 uses their OWN valid key, so the signature always checks out. They try
to cast a ballot worth more than one vote. Each variant swaps ciphertexts into
an honest ballot and re-signs it:
  * stuffing:     Enc(10) for Alice
  * over-voting:  Enc(1) for Alice AND Bob
  * negative:     Enc(2) for Alice, Enc(-1) for Bob (the sum is still 1!)
A ballot's proof cannot be made to fit ciphertexts it wasn't made for, so check 5
(zero-knowledge proof) rejects all three.
"""
from _common import banner, outcome
from crypto_utils import encrypt, ct_hex, ballot_message, ed_sign, load_ed_key
from election import load_params
from voter import build_ballot, submit

params = load_params()
h, eid, v_id = params["_h"], params["election_id"], "voter_3"
sk = load_ed_key(f"keys/{v_id}.pem")

banner("ATTACK 2: malicious ballots from a registered voter (voter_3)")


def tampered(values):
    ballot, _ = build_ballot(params, v_id, 0, sk)
    ballot["ciphers"] = [ct_hex(encrypt(h, m)[0]) for m in values]
    ballot["signature"] = ed_sign(sk, ballot_message(eid, v_id, ballot["ciphers"], ballot["proof"]))
    return ballot


for label, values in [("Ballot stuffing  [10, 0, 0]", [10, 0, 0]),
                      ("Over-voting      [1, 1, 0]", [1, 1, 0]),
                      ("Negative vote    [2, -1, 0]", [2, -1, 0])]:
    outcome(label, submit(tampered(values)))
