"""
Attack 10: Group too small: recover the election secret key (offline).

Moscow 2019 used ElGamal keys under 256 bits; they were broken in minutes on a
PC (Gaudry & Golovnev). This script builds a toy ~40-bit ElGamal group, recovers
the secret key x from the public key h with baby-step giant-step, and decrypts a
ballot with it. It then estimates the same attack against real group sizes.
"""
import math
import secrets
import time

from _common import banner


def is_probable_prime(n, rounds=32):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def toy_safe_prime(bits):
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        if is_probable_prime(q) and is_probable_prime(2 * q + 1):
            return 2 * q + 1, q


def bsgs(g, h, q, p):
    m = math.isqrt(q) + 1
    table, e = {}, 1
    for j in range(m):
        table.setdefault(e, j)
        e = e * g % p
    step, gamma = pow(g, -m, p), h
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * step % p
    return None


banner("ATTACK 10: small group -> election key recovery (offline)")
p, q = toy_safe_prime(40)
g = 4                                    # a square, so it generates the order-q subgroup
x = secrets.randbelow(q - 1) + 1         # election secret
h = pow(g, x, p)
r, vote = secrets.randbelow(q), 1        # a ballot: Enc(1) = (g^r, g^1 * h^r)
c1, c2 = pow(g, r, p), pow(g, vote, p) * pow(h, r, p) % p

t = time.time()
found = bsgs(g, h, q, p)
dt = time.time() - t
print(f"  toy group: p = {p} ({p.bit_length()} bits)")
print(f"  recovered x in {dt:.2f}s: {found == x}")
gm = c2 * pow(pow(c1, found, p), -1, p) % p
print(f"  decrypted the ballot with the stolen key: vote = {1 if gm == g else 0}")

ops = math.isqrt(q) / max(dt, 1e-6)      # group operations per second on this machine
year = 3600 * 24 * 365
print("\n  Same generic attack (Pollard rho / BSGS, ~sqrt(group order) operations):")
for label, bits in [("Moscow 2019 (<256-bit prime field)", None),
                    ("old secure-evm: 1024-bit MODP", None),
                    ("this project: P-256 (order ~2^256)", 256)]:
    if bits is None:
        print(f"    {label:<38} broken faster by number-field sieve, "
              "not generic attacks (see below)")
    else:
        print(f"    {label:<38} ~2^{bits // 2} ops = ~{2 ** (bits // 2) / ops / year:.1e} years here")
print("  Moscow's keys fell in ~5-8 minutes each to the number-field sieve (CADO-NFS).")
print("  A 1024-bit MODP group gives ~80-bit security, and one precomputation breaks")
print("  EVERY key that shares the prime (Logjam, 2015). Elliptic curves have no")
print("  number-field-sieve shortcut, so P-256 keeps its full ~128-bit security.")
