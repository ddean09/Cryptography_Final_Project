"""
Attack 7: Man-in-the-middle that silently drops the ballot (integrity/availability).

The old project used plain TCP and an unsigned "ACCEPTED" reply. A proxy could
drop the ballot, reply "ACCEPTED", and the voter would never know their vote was lost.
  a) The attacker runs a TLS proxy on :6001 with its own certificate and tries
     to intercept voter_4. The voter pins the election CA, so the handshake
     fails and the ballot is never sent.
  b) Even if the attacker got past TLS (e.g. a stolen certificate), its fake
     "ACCEPTED" reply needs a receipt signed by the election server's
     board key. The voter checks that and catches the forgery.
"""
import datetime
import os
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from _common import banner, SCRATCH
from crypto_utils import new_ed_key, ed_sign
from election import load_params, entry_hash
from voter import build_ballot, cast_vote, verify_receipt

banner("ATTACK 7: man-in-the-middle with a fake 'ACCEPTED'")

# Attacker's self-made certificate for "localhost"
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256()))
cert_path, key_path = os.path.join(SCRATCH, "mitm_cert.pem"), os.path.join(SCRATCH, "mitm_key.pem")
with open(cert_path, "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
with open(key_path, "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert_path, key_path)
lsock = socket.socket()
lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
lsock.bind(("127.0.0.1", 6001))
lsock.listen()


def mitm():
    raw, _ = lsock.accept()
    try:
        with ctx.wrap_socket(raw, server_side=True):
            print("  [MITM] handshake succeeded?!")
    except (ssl.SSLError, OSError) as e:
        print(f"  [MITM] voter refused our certificate ({type(e).__name__})")


t = threading.Thread(target=mitm)
t.start()
print("a) voter_4 is lured to the attacker's port 6001:")
cast_vote("voter_4", 1, port=6001)
t.join()
lsock.close()

print("\nb) attacker forges an 'ACCEPTED' receipt with its own signing key:")
params = load_params()
ballot, _ = build_ballot(params, "voter_4", 1)
fake_key = new_ed_key()
h = entry_hash(99, "f" * 64, "ballot", ballot)
fake_receipt = {"index": 99, "prev": "f" * 64, "type": "ballot", "body": ballot,
                "hash": h, "sig": ed_sign(fake_key, h)}
ok, why = verify_receipt(params, ballot, fake_receipt)
print(f"  voter's receipt check -> {'ACCEPTED (attack worked!)' if ok else 'REJECTED: ' + why}")
