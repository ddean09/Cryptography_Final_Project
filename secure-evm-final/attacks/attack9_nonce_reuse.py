"""
Attack 9: Signature nonce reuse leaks the voter's signing key (offline).

The old project used Schnorr signatures s = k - sk*e with a random nonce k. If a
voting client's random number generator ever repeats k, as happened with the
Sony PS3, Android Bitcoin wallets and others, two signatures give up the key:
    s1 - s2 = sk*(e2 - e1)   =>   sk = (s1 - s2) / (e2 - e1)
With the key, an attacker can sign ballots as that voter.

This project uses Ed25519, which derives the nonce deterministically from the key
and the message (RFC 8032). The same message always gives the same signature,
and different messages get different nonces. The RNG never touches the nonce,
so it cannot repeat one.
"""
from _common import banner
from crypto_utils import hash_to_scalar, rand_scalar, new_ed_key
from ec_group import G, N

banner("ATTACK 9: Schnorr nonce reuse -> private key recovery (offline)")

# --- the victim: Schnorr signer with a broken RNG that repeats k --------------
victim_sk = rand_scalar()
victim_pk = victim_sk * G
STUCK_K = rand_scalar()


def bad_sign(msg):
    r = STUCK_K * G
    e = hash_to_scalar("schnorr", r, msg)
    return e, (STUCK_K - victim_sk * e) % N


m1, m2 = "ballot for Alice", "ballot for Bob"
(e1, s1), (e2, s2) = bad_sign(m1), bad_sign(m2)
recovered = (s1 - s2) * pow(e2 - e1, -1, N) % N
print(f"  two signatures with the same nonce, recovered key matches: {recovered * G == victim_pk}")
print(f"  victim sk = {hex(victim_sk)[:20]}...  recovered = {hex(recovered)[:20]}...")

# --- the fix: Ed25519 deterministic nonces ------------------------------------
sk = new_ed_key()
a1, a2, b = sk.sign(m1.encode()), sk.sign(m1.encode()), sk.sign(m2.encode())
print("\n  Ed25519 (used by this project):")
print(f"    same message twice -> identical signature: {a1 == a2}  (nothing new leaks)")
print(f"    different messages -> different nonce R:   {a1[:32] != b[:32]}")
