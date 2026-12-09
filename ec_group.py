"""
NIST P-256 (secp256r1) elliptic-curve group, in pure Python.

Why this group:
  * ~128-bit security. The best known attack (Pollard rho) needs ~2^128 group
    operations. The old 1024-bit MODP group gave only ~80 bits and is shared by
    many systems, which makes Logjam-style precomputation worthwhile.
  * Prime order n (cofactor 1). Every valid curve point other than the identity
    is a generator of the whole group, so after checking "is this point on the
    curve?" there are no small-subgroup tricks left.
  * Points are 33 bytes (compressed) instead of 128 bytes.

The arithmetic here is NOT constant time (Python big ints). That's fine for a
demo, but a production voting client would use a hardened library to avoid
timing side channels.
"""

P = 2**256 - 2**224 + 2**192 + 2**96 - 1          # field prime (P % 4 == 3)
A = P - 3                                           # curve: y^2 = x^3 - 3x + b
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # group order
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

_JINF = (1, 1, 0)  # point at infinity in Jacobian coordinates


def _on_curve(x, y):
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


class Point:
    """An immutable point on P-256. Point() is the identity (point at infinity)."""
    __slots__ = ("x", "y")

    def __init__(self, x=None, y=None):
        if (x is None) != (y is None):
            raise ValueError("bad point")
        if x is not None and not _on_curve(x, y):
            raise ValueError("point not on curve")
        self.x, self.y = x, y

    @classmethod
    def _raw(cls, x, y):  # internal: skip the on-curve check for computed points
        p = cls.__new__(cls)
        p.x, p.y = x, y
        return p

    @property
    def is_identity(self):
        return self.x is None

    def __eq__(self, other):
        return isinstance(other, Point) and self.x == other.x and self.y == other.y

    def __hash__(self):
        return hash((self.x, self.y))

    def __repr__(self):
        return f"Point({self.hex()[:12]}...)" if not self.is_identity else "Point(identity)"

    def __neg__(self):
        return self if self.is_identity else Point._raw(self.x, (-self.y) % P)

    def __add__(self, other):
        if self.is_identity:
            return other
        if other.is_identity:
            return self
        if self.x == other.x:
            if (self.y + other.y) % P == 0:
                return IDENTITY
            lam = (3 * self.x * self.x + A) * pow(2 * self.y, -1, P) % P
        else:
            lam = (other.y - self.y) * pow(other.x - self.x, -1, P) % P
        x3 = (lam * lam - self.x - other.x) % P
        y3 = (lam * (self.x - x3) - self.y) % P
        return Point._raw(x3, y3)

    def __sub__(self, other):
        return self + (-other)

    def __rmul__(self, k):
        if not isinstance(k, int):
            return NotImplemented
        return _scalar_mult(k, self)

    __mul__ = __rmul__

    # --- encoding (SEC1 compressed) ---
    def hex(self):
        if self.is_identity:
            return "00"
        return ("02" if self.y % 2 == 0 else "03") + format(self.x, "064x")

    @staticmethod
    def from_hex(s, allow_identity=False):
        """Strict decoder: rejects off-curve points, non-canonical encodings and
        (unless allowed) the identity. This is the 'group membership check'."""
        if not isinstance(s, str):
            raise ValueError("point must be a hex string")
        if s == "00":
            if allow_identity:
                return IDENTITY
            raise ValueError("identity point not allowed")
        if len(s) != 66 or s[:2] not in ("02", "03") or s != s.lower():
            raise ValueError("bad point encoding")
        x = int(s[2:], 16)
        if x >= P:
            raise ValueError("bad point encoding")
        y2 = (x * x * x + A * x + B) % P
        y = pow(y2, (P + 1) // 4, P)
        if y * y % P != y2:
            raise ValueError("point not on curve")
        if y % 2 != int(s[:2], 16) - 2:
            y = P - y
        return Point._raw(x, y)


IDENTITY = Point()
G = Point(GX, GY)


# --- Jacobian-coordinate scalar multiplication (fast path) ---
def _jdouble(p):
    X, Y, Z = p
    if Z == 0 or Y == 0:
        return _JINF
    delta = Z * Z % P
    gamma = Y * Y % P
    beta = X * gamma % P
    alpha = 3 * (X - delta) * (X + delta) % P
    X3 = (alpha * alpha - 8 * beta) % P
    Z3 = ((Y + Z) ** 2 - gamma - delta) % P
    Y3 = (alpha * (4 * beta - X3) - 8 * gamma * gamma) % P
    return (X3, Y3, Z3)


def _jadd(p1, p2):
    if p1[2] == 0:
        return p2
    if p2[2] == 0:
        return p1
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2
    Z1Z1 = Z1 * Z1 % P
    Z2Z2 = Z2 * Z2 % P
    U1 = X1 * Z2Z2 % P
    U2 = X2 * Z1Z1 % P
    S1 = Y1 * Z2 * Z2Z2 % P
    S2 = Y2 * Z1 * Z1Z1 % P
    if U1 == U2:
        return _jdouble(p1) if S1 == S2 else _JINF
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    H2 = H * H % P
    H3 = H * H2 % P
    U1H2 = U1 * H2 % P
    X3 = (R * R - H3 - 2 * U1H2) % P
    Y3 = (R * (U1H2 - X3) - S1 * H3) % P
    Z3 = H * Z1 * Z2 % P
    return (X3, Y3, Z3)


def _scalar_mult(k, pt):
    k %= N
    if k == 0 or pt.is_identity:
        return IDENTITY
    base = (pt.x, pt.y, 1)
    acc = _JINF
    for bit in bin(k)[2:]:
        acc = _jdouble(acc)
        if bit == "1":
            acc = _jadd(acc, base)
    X, Y, Z = acc
    if Z == 0:
        return IDENTITY
    zinv = pow(Z, -1, P)
    zinv2 = zinv * zinv % P
    return Point._raw(X * zinv2 % P, Y * zinv2 * zinv % P)
