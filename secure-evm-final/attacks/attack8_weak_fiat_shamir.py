"""
Attack 8: Weak Fiat-Shamir (the bug class behind Helios 2012 and Swiss Post 2019).

A non-interactive ZK proof is only sound if its challenge hash covers everything:
the statement (public key, ciphertexts), the commitments, and the context. This
script builds two deliberately WEAK verifiers, forges proofs that they accept,
and shows the project's real verifier rejecting the same forgeries. It works
offline and does not touch the server.

  a) Challenge leaves out the commitments: anyone can "prove" any ciphertext.
     We forge a ballot of [1, 1, 1] (three votes in one ballot).
  b) Challenge leaves out the voter's identity: a ballot plus its proof can be
     copied under another voter's name (Cortier-Smyth ballot copying, which
     breaks privacy by counting the copied vote twice).
"""
from _common import banner
from crypto_utils import encrypt, hash_to_scalar, rand_scalar, verify_vote, make_vote
from ec_group import G, N, IDENTITY
from election import load_params

params = load_params()
h, eid = params["_h"], params["election_id"]
banner("ATTACK 8: weak Fiat-Shamir proof forgery (offline)")


# ---- a) commitments missing from the hash ------------------------------------
def weak_verify_no_commitments(cts, proof, ctx):
    for (a, b), (c0, c1, z0, z1) in zip(cts, proof["bits"]):
        if (c0 + c1) % N != hash_to_scalar("bit", *ctx, h, a, b):        # <- no A0,B0,A1,B1
            return False
    A = sum((a for a, _ in cts), IDENTITY)
    B = sum((b for _, b in cts), IDENTITY)
    c, z = proof["sum"]
    return c == hash_to_scalar("sum", *ctx, G, A, h, B - G)               # <- no t1,t2


def forge(cts, ctx):
    bits = []
    for a, b in cts:
        ch = hash_to_scalar("bit", *ctx, h, a, b)
        c0 = rand_scalar()
        bits.append([c0, (ch - c0) % N, rand_scalar(), rand_scalar()])  # z values: anything
    A = sum((a for a, _ in cts), IDENTITY)
    B = sum((b for _, b in cts), IDENTITY)
    return {"bits": bits, "sum": [hash_to_scalar("sum", *ctx, G, A, h, B - G), rand_scalar()]}


ctx = (eid, "voter_3")
cts = [encrypt(h, 1)[0] for _ in range(3)]          # a vote for EVERY candidate
fake = forge(cts, ctx)
print("a) forged proof for the 3-vote ballot [1, 1, 1]")
print(f"   weak verifier (no commitments in hash): {'ACCEPTS: 3 votes counted' if weak_verify_no_commitments(cts, fake, ctx) else 'rejects'}")
print(f"   project verifier (strong Fiat-Shamir):  {'accepts' if verify_vote(h, cts, fake, ctx) else 'REJECTS'}")

# ---- b) voter identity missing from the hash ---------------------------------
weak_ctx = (eid,)                                    # <- no voter_id
cts1, proof1, _ = make_vote(h, 3, 0, weak_ctx)       # voter_1's ballot in the weak scheme
print("\nb) voter_5 copies voter_1's ciphertexts + proof as their own ballot")
print(f"   weak scheme (no voter ID in hash):      {'ACCEPTS the copy' if verify_vote(h, cts1, proof1, weak_ctx) else 'rejects'}")
cts1s, proof1s, _ = make_vote(h, 3, 0, (eid, "voter_1"))
print(f"   project scheme (voter ID in hash):      {'accepts' if verify_vote(h, cts1s, proof1s, (eid, 'voter_5')) else 'REJECTS the copy'}")
print("   (a live version of this attack is attack 3f, which the server rejects at check 5)")
