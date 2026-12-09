"""
Cryptographic building blocks for secure-evm-final.

  * Exponential ElGamal on P-256 (ec_group.py) for homomorphic tallying
  * Zero-knowledge proofs (non-interactive, "strong" Fiat-Shamir with SHA-512)
      - CDS disjunctive Chaum-Pedersen: each ciphertext encrypts 0 OR 1
      - Chaum-Pedersen (DLEQ): the ballot sums to exactly 1;
        a trustee's decryption share is correct
      - Schnorr proof of knowledge: used in the trustees' key generation
  * Ed25519 signatures (deterministic nonces, RFC 8032) via `cryptography`
  * Threshold helpers: Lagrange coefficients, small discrete log
"""
import hashlib
import json
import os
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from ec_group import Point, G, N, IDENTITY

GROUP_NAME = "P-256"
PROTOCOL = "secure-evm-final/v1"


def canonical(obj):
    """Deterministic JSON bytes-as-str, used for everything that is hashed or signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Hashing (Fiat-Shamir)
# ---------------------------------------------------------------------------
def _enc(item):
    if isinstance(item, Point):
        return item.hex()
    if isinstance(item, bytes):
        return item.hex()
    return str(item)


def hash_to_scalar(tag, *parts):
    """Strong Fiat-Shamir challenge.

    Every input is length-prefixed, and the protocol name, group and generator are
    always included. Callers must also pass the full statement (public key,
    ciphertexts) and the commitments. Leaving either out is what broke Helios (2012)
    and the Swiss Post system (2019). SHA-512 is reduced mod N, so the bias is
    negligible.
    """
    h = hashlib.sha512()
    for item in (PROTOCOL, tag, GROUP_NAME, G) + tuple(parts):
        data = _enc(item).encode()
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    return int.from_bytes(h.digest(), "big") % N


def rand_scalar():
    return secrets.randbelow(N - 1) + 1


def is_scalar(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < N


# ---------------------------------------------------------------------------
# Exponential ElGamal:  Enc(m) = (r*G, m*G + r*h)
# ---------------------------------------------------------------------------
def encrypt(h, m, r=None):
    if r is None:
        r = rand_scalar()
    return (r * G, m * G + r * h), r


def add_ct(ct1, ct2):
    """Homomorphic addition: Enc(m1) + Enc(m2) = Enc(m1 + m2)."""
    return (ct1[0] + ct2[0], ct1[1] + ct2[1])


def ct_hex(ct):
    return [ct[0].hex(), ct[1].hex()]


# ---------------------------------------------------------------------------
# Chaum-Pedersen / DLEQ: prove log_{g1}(y1) == log_{g2}(y2) == x
# ---------------------------------------------------------------------------
def _scalar_pair(proof):
    return isinstance(proof, list) and len(proof) == 2 and all(is_scalar(v) for v in proof)


def dleq_prove(tag, g1, y1, g2, y2, x, context):
    w = rand_scalar()
    t1, t2 = w * g1, w * g2
    c = hash_to_scalar(tag, *context, g1, y1, g2, y2, t1, t2)
    return [c, (w + c * x) % N]


def dleq_verify(tag, g1, y1, g2, y2, proof, context):
    if not _scalar_pair(proof):
        return False
    c, z = proof
    t1 = z * g1 - c * y1
    t2 = z * g2 - c * y2
    return hash_to_scalar(tag, *context, g1, y1, g2, y2, t1, t2) == c


def schnorr_pok_prove(tag, Y, x, context):
    """Proof of knowledge of x with Y = x*G (stops rogue-key attacks in the DKG)."""
    w = rand_scalar()
    t = w * G
    c = hash_to_scalar(tag, *context, Y, t)
    return [c, (w + c * x) % N]


def schnorr_pok_verify(tag, Y, proof, context):
    if not _scalar_pair(proof):
        return False
    c, z = proof
    return hash_to_scalar(tag, *context, Y, z * G - c * Y) == c


# ---------------------------------------------------------------------------
# Ballot proofs
# ---------------------------------------------------------------------------
def _bit_prove(h, a, b, m, r, context):
    """CDS OR-proof that (a, b) = (r*G, m*G + r*h) with m in {0, 1}."""
    c, z, A, B = [0, 0], [0, 0], [None, None], [None, None]
    fake = 1 - m
    c[fake], z[fake] = rand_scalar(), rand_scalar()          # simulate the false branch
    A[fake] = z[fake] * G - c[fake] * a
    B[fake] = z[fake] * h - c[fake] * (b - fake * G)
    w = rand_scalar()                                         # honest real branch
    A[m], B[m] = w * G, w * h
    ch = hash_to_scalar("bit", *context, h, a, b, A[0], B[0], A[1], B[1])
    c[m] = (ch - c[fake]) % N
    z[m] = (w + c[m] * r) % N
    return [c[0], c[1], z[0], z[1]]


def _bit_verify(h, a, b, proof, context):
    if not (isinstance(proof, list) and len(proof) == 4 and all(is_scalar(v) for v in proof)):
        return False
    c0, c1, z0, z1 = proof
    A0, B0 = z0 * G - c0 * a, z0 * h - c0 * b
    A1, B1 = z1 * G - c1 * a, z1 * h - c1 * (b - G)
    ch = hash_to_scalar("bit", *context, h, a, b, A0, B0, A1, B1)
    return (c0 + c1) % N == ch


def make_vote(h, n_candidates, choice, context, randomness=None):
    """Encrypt a one-hot vote and prove it is well formed.

    Returns (ciphertexts, proof, randomness). `randomness` may be supplied (for the
    Benaloh audit and the attack demos). Normally it is fresh and secret.
    """
    if not (isinstance(choice, int) and 0 <= choice < n_candidates):
        raise ValueError(f"choice must be between 0 and {n_candidates - 1}")
    if randomness is None:
        randomness = [rand_scalar() for _ in range(n_candidates)]
    m = [1 if i == choice else 0 for i in range(n_candidates)]
    cts = [encrypt(h, mi, ri)[0] for mi, ri in zip(m, randomness)]
    bits = [_bit_prove(h, a, b, mi, ri, context) for (a, b), mi, ri in zip(cts, m, randomness)]
    A = sum((a for a, _ in cts), IDENTITY)
    B = sum((b for _, b in cts), IDENTITY)
    R = sum(randomness) % N
    total = dleq_prove("sum", G, A, h, B - G, R, context)
    return cts, {"bits": bits, "sum": total}, randomness


def verify_vote(h, cts, proof, context):
    """Every ciphertext encrypts 0 or 1, and together they encrypt exactly 1."""
    if not (isinstance(proof, dict) and set(proof) == {"bits", "sum"}):
        return False
    bits = proof["bits"]
    if not (isinstance(bits, list) and len(bits) == len(cts)):
        return False
    if not all(_bit_verify(h, a, b, bp, context) for (a, b), bp in zip(cts, bits)):
        return False
    A = sum((a for a, _ in cts), IDENTITY)
    B = sum((b for _, b in cts), IDENTITY)
    return dleq_verify("sum", G, A, h, B - G, proof["sum"], context)


def ballot_message(election_id, voter_id, cipher_hex, proof):
    """What the voter signs: binds the ballot to this election and this voter."""
    return canonical({
        "protocol": PROTOCOL, "election_id": election_id, "voter_id": voter_id,
        "ciphers": cipher_hex, "proof": proof,
    })


# ---------------------------------------------------------------------------
# Ed25519 signatures
# ---------------------------------------------------------------------------
def ed_pk_hex(sk):
    return sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def ed_sign(sk, message):
    return sk.sign(message.encode()).hex()


def ed_verify(pk_hex, message, sig_hex):
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
        pk.verify(bytes.fromhex(sig_hex), message.encode())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def save_private_key(sk, path):
    data = sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def load_ed_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def new_ed_key():
    return Ed25519PrivateKey.generate()


# ---------------------------------------------------------------------------
# Threshold decryption helpers
# ---------------------------------------------------------------------------
def lagrange_at_zero(ids):
    """Coefficients l_j with sum_j l_j * f(j) = f(0) for a polynomial of degree < len(ids)."""
    coeffs = {}
    for j in ids:
        num, den = 1, 1
        for m in ids:
            if m != j:
                num = num * m % N
                den = den * (m - j) % N
        coeffs[j] = num * pow(den, -1, N) % N
    return coeffs


def small_dlog(M, max_m):
    """Find m in [0, max_m] with M = m*G (vote counts are small)."""
    acc = IDENTITY
    for m in range(max_m + 1):
        if acc == M:
            return m
        acc = acc + G
    raise ValueError("count out of range: tally inconsistent")
