import secrets
import hashlib
import json

# RFC 2409 1024-bit MODP Group (Safe Prime)
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08"
    "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431"
    "B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42"
    "E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1"
    "FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16
)
G = 2
Q = (P - 1) // 2


def hash_to_int(*args):
    """Fiat-Shamir hash. Each input is length-prefixed so that, e.g.,
    (12, 3) and (1, 23) hash differently."""
    h = hashlib.sha256()
    for arg in args:
        data = str(arg).encode()
        h.update(len(data).to_bytes(8, 'big'))
        h.update(data)
    return int.from_bytes(h.digest(), 'big') % Q


def rand_scalar():
    return secrets.randbelow(Q - 1) + 1


def is_group_element(x):
    """True if x is a valid member of the order-Q subgroup (rejects 0, 1-P range
    violations, and elements outside the subgroup)."""
    return isinstance(x, int) and 1 <= x < P and pow(x, Q, P) == 1


def is_scalar(x):
    return isinstance(x, int) and 0 <= x < Q


# --- Schnorr Signatures ---
def schnorr_keygen():
    sk = rand_scalar()
    pk = pow(G, sk, P)
    return sk, pk


def schnorr_sign(sk, message):
    k = rand_scalar()
    r = pow(G, k, P)
    e = hash_to_int(r, message)
    s = (k - sk * e) % Q
    return (e, s)


def schnorr_verify(pk, message, signature):
    if len(signature) != 2:
        return False
    e, s = signature
    if not (is_scalar(e) and is_scalar(s)):
        return False
    rv = (pow(G, s, P) * pow(pk, e, P)) % P
    return hash_to_int(rv, message) == e


def ballot_message(election_id, voter_id, ciphertexts, proof):
    """Canonical bytes a voter signs: binds the ballot to this election and voter."""
    return json.dumps({
        "election_id": election_id,
        "voter_id": voter_id,
        "ciphers": [list(c) for c in ciphertexts],
        "proof": proof,
    }, sort_keys=True, separators=(",", ":"))


# --- Exponential ElGamal ---
def elgamal_encrypt(pk, m, r=None):
    """Encrypts m as (c1, c2) = (g^r, g^m * h^r)"""
    if r is None:
        r = rand_scalar()
    c1 = pow(G, r, P)
    c2 = (pow(G, m, P) * pow(pk, r, P)) % P
    return (c1, c2), r


def elgamal_homomorphic_add(ct1, ct2):
    """Multiplies ciphertexts to add plaintexts: E(m1) * E(m2) = E(m1+m2)"""
    return ((ct1[0] * ct2[0]) % P, (ct1[1] * ct2[1]) % P)


# --- Zero-knowledge proofs ---
#
# Each ballot carries two kinds of non-interactive (Fiat-Shamir) proofs:
#   1. For every ciphertext (a, b): a CDS disjunctive Chaum-Pedersen proof that
#      it encrypts 0 OR 1, without revealing which.
#   2. For the whole vector: a Chaum-Pedersen proof that the product of all
#      ciphertexts encrypts exactly 1 (so exactly one candidate gets the vote).
# Together these prove the ballot is a valid one-hot vector.
#
# `context` (election id + voter id) goes into every challenge, so a proof
# cannot be copied into another voter's ballot or another election.

def _bit_proof(pk, a, b, m, r, context):
    """CDS OR-proof that (a, b) = (g^r, g^m h^r) with m in {0, 1}."""
    c = [0, 0]
    z = [0, 0]
    A = [0, 0]
    B = [0, 0]

    # Simulate the branch we are NOT in.
    fake = 1 - m
    c[fake] = secrets.randbelow(Q)
    z[fake] = secrets.randbelow(Q)
    b_fake = (b * pow(G, -fake, P)) % P
    A[fake] = (pow(G, z[fake], P) * pow(a, -c[fake], P)) % P
    B[fake] = (pow(pk, z[fake], P) * pow(b_fake, -c[fake], P)) % P

    # Honest commitment for the real branch.
    w = secrets.randbelow(Q)
    A[m] = pow(G, w, P)
    B[m] = pow(pk, w, P)

    challenge = hash_to_int("bit", *context, a, b, A[0], B[0], A[1], B[1])
    c[m] = (challenge - c[fake]) % Q
    z[m] = (w + c[m] * r) % Q
    return [c[0], c[1], z[0], z[1]]


def _verify_bit_proof(pk, a, b, proof, context):
    if not (isinstance(proof, list) and len(proof) == 4 and all(is_scalar(v) for v in proof)):
        return False
    c0, c1, z0, z1 = proof
    A, B = [], []
    for j, (cj, zj) in enumerate(((c0, z0), (c1, z1))):
        b_j = (b * pow(G, -j, P)) % P
        A.append((pow(G, zj, P) * pow(a, -cj, P)) % P)
        B.append((pow(pk, zj, P) * pow(b_j, -cj, P)) % P)
    challenge = hash_to_int("bit", *context, a, b, A[0], B[0], A[1], B[1])
    return (c0 + c1) % Q == challenge


def _sum_proof(pk, A, B, R, context):
    """Chaum-Pedersen proof that log_g(A) == log_h(B / g), i.e. (A, B) encrypts 1."""
    w = secrets.randbelow(Q)
    t1 = pow(G, w, P)
    t2 = pow(pk, w, P)
    c = hash_to_int("sum", *context, A, B, t1, t2)
    z = (w + c * R) % Q
    return [c, z]


def _verify_sum_proof(pk, A, B, proof, context):
    if not (isinstance(proof, list) and len(proof) == 2 and all(is_scalar(v) for v in proof)):
        return False
    c, z = proof
    B1 = (B * pow(G, -1, P)) % P
    t1 = (pow(G, z, P) * pow(A, -c, P)) % P
    t2 = (pow(pk, z, P) * pow(B1, -c, P)) % P
    return hash_to_int("sum", *context, A, B, t1, t2) == c


def generate_vote_proof(pk, candidates, chosen_idx, context):
    """Encrypts a one-hot vote and proves it is well formed.

    Returns (ciphertexts, proof) where proof = {"bits": [...], "sum": [...]}.
    """
    if not (0 <= chosen_idx < candidates):
        raise ValueError(f"choice must be between 0 and {candidates - 1}")

    m = [0] * candidates
    m[chosen_idx] = 1
    ciphertexts, randomness = [], []
    for val in m:
        ct, r = elgamal_encrypt(pk, val)
        ciphertexts.append(ct)
        randomness.append(r)

    bit_proofs = [
        _bit_proof(pk, ct[0], ct[1], val, r, context)
        for ct, val, r in zip(ciphertexts, m, randomness)
    ]

    A, B = 1, 1
    for a, b in ciphertexts:
        A, B = (A * a) % P, (B * b) % P
    R = sum(randomness) % Q
    sum_proof = _sum_proof(pk, A, B, R, context)

    return ciphertexts, {"bits": bit_proofs, "sum": sum_proof}


def verify_vote_proof(pk, ciphertexts, proof, context):
    """Checks every ciphertext encrypts 0 or 1 and that they sum to exactly 1.
    Assumes the ciphertexts were already checked with is_group_element."""
    if not isinstance(proof, dict):
        return False
    bits = proof.get("bits")
    if not (isinstance(bits, list) and len(bits) == len(ciphertexts)):
        return False
    for (a, b), bp in zip(ciphertexts, bits):
        if not _verify_bit_proof(pk, a, b, bp, context):
            return False

    A, B = 1, 1
    for a, b in ciphertexts:
        A, B = (A * a) % P, (B * b) % P
    return _verify_sum_proof(pk, A, B, proof.get("sum"), context)
