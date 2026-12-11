"""
Creates a new election:
  * 3 trustees run a 2-of-3 distributed key generation (joint-Feldman / Pedersen
    DKG). The election secret key x is never created in one place.
  * Each voter gets an Ed25519 signing key (keys/voter_i.pem).
  * The server gets an Ed25519 key for signing bulletin-board entries (receipts)
    and a TLS 1.3 certificate issued by a one-time CA. The CA's private key is
    thrown away right after issuing.

Public output:  election_params.json, public/ca_cert.pem
Secret output:  keys/ (voters, server)  trustees/ (one share per trustee)
"""
import datetime
import ipaddress
import json
import os
import secrets
import shutil

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from crypto_utils import (
    rand_scalar, schnorr_pok_prove, schnorr_pok_verify, new_ed_key, ed_pk_hex,
    save_private_key,
)
from ec_group import G, N, IDENTITY
from election import PARAMS_FILE, CA_CERT

CANDIDATES = ["Alice", "Bob", "Carol"]
N_VOTERS = 5
N_TRUSTEES = 3
THRESHOLD = 2          # any 2 of the 3 trustees can decrypt the tally; 1 alone cannot
MIN_BALLOTS = 3        # trustees refuse to decrypt tallies smaller than this


def run_dkg(election_id, n, t):
    """Joint-Feldman DKG, simulated in one process. In a real election each trustee
    runs on its own machine and shares travel over private channels."""
    polys = {i: [rand_scalar() for _ in range(t)] for i in range(1, n + 1)}
    commits = {i: [a * G for a in poly] for i, poly in polys.items()}
    poks = {i: schnorr_pok_prove("dkg-pok", commits[i][0], polys[i][0], (election_id, str(i)))
            for i in polys}

    shares = {}
    for j in range(1, n + 1):
        xj = 0
        for i in polys:
            assert schnorr_pok_verify("dkg-pok", commits[i][0], poks[i], (election_id, str(i)))
            s_ij = sum(a * pow(j, k, N) for k, a in enumerate(polys[i])) % N
            # Trustee j checks trustee i's share against i's public commitments (Feldman VSS)
            expected = sum((pow(j, k, N) * C for k, C in enumerate(commits[i])), IDENTITY)
            if s_ij * G != expected:
                raise RuntimeError(f"trustee {i} sent trustee {j} a bad share")
            xj = (xj + s_ij) % N
        shares[j] = xj
    polys.clear()  # nobody keeps the polynomials, so nobody can rebuild x

    h = sum((commits[i][0] for i in commits), IDENTITY)
    vks = {str(j): (x * G).hex() for j, x in shares.items()}
    transcript = {
        "n": n, "threshold": t, "verification_keys": vks,
        "commitments": {str(i): [C.hex() for C in cs] for i, cs in commits.items()},
        "pok": {str(i): p for i, p in poks.items()},
    }
    return h, shares, transcript


def make_tls_material():
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "secure-evm election CA")])
    ca_cert = (x509.CertificateBuilder()
               .subject_name(ca_name).issuer_name(ca_name)
               .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(minutes=5))
               .not_valid_after(now + datetime.timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                              critical=True)
               # Python 3.13+ verifies with VERIFY_X509_STRICT, which requires key identifiers
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                              critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                              critical=False)
               .sign(ca_key, hashes.SHA256()))

    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
                .issuer_name(ca_name)
                .public_key(srv_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                    critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                               critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()),
                               critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                               critical=False)
                .sign(ca_key, hashes.SHA256()))
    del ca_key  # one-time CA: nobody can issue another "valid" server certificate

    with open(CA_CERT, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    with open("keys/server_tls_cert.pem", "wb") as f:
        f.write(srv_cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open("keys/server_tls_key.pem", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(srv_key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))


def setup():
    # A new election starts from a clean slate.
    for d in ("keys", "trustees", "public", "receipts"):
        shutil.rmtree(d, ignore_errors=True)
    for d in ("keys", "trustees", "public", "public/shares", "receipts"):
        os.makedirs(d, mode=0o700 if d in ("keys", "trustees") else 0o755)

    election_id = secrets.token_hex(16)
    h, shares, transcript = run_dkg(election_id, N_TRUSTEES, THRESHOLD)
    for j, xj in shares.items():
        path = f"trustees/trustee_{j}.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"trustee_id": j, "election_id": election_id, "share": xj}, f, indent=2)

    voters = {}
    for i in range(1, N_VOTERS + 1):
        v_id = f"voter_{i}"
        sk = new_ed_key()
        save_private_key(sk, f"keys/{v_id}.pem")
        voters[v_id] = {"pk": ed_pk_hex(sk)}

    server_sk = new_ed_key()
    save_private_key(server_sk, "keys/server_signing.pem")
    make_tls_material()

    params = {
        "protocol": "secure-evm-final/v1",
        "group": "P-256",
        "election_id": election_id,
        "candidates": CANDIDATES,
        "h": h.hex(),
        "voters": voters,
        "server_pk": ed_pk_hex(server_sk),
        "trustees": transcript,
        "min_ballots": MIN_BALLOTS,
    }
    with open(PARAMS_FILE, "w") as f:
        json.dump(params, f, indent=2)

    print(f"[+] Election {election_id} created (group P-256, {len(CANDIDATES)} candidates)")
    print(f"[+] {N_TRUSTEES} trustees hold key shares ({THRESHOLD}-of-{N_TRUSTEES}); "
          "the full secret key was never assembled")
    print(f"[+] {N_VOTERS} voter Ed25519 keys in keys/  |  trustee shares in trustees/")
    print("[+] TLS 1.3 certificate issued; CA certificate at public/ca_cert.pem")


if __name__ == "__main__":
    setup()
