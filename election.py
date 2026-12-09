"""Election parameters, ballot validation, bulletin board, and tally math.
Shared by the server, trustees, tally and the public verifier, so every party
applies exactly the same checks."""
import hashlib
import json
import os

from crypto_utils import (
    canonical, ed_sign, ed_verify, ballot_message, verify_vote, add_ct, ct_hex,
    dleq_verify, schnorr_pok_verify, lagrange_at_zero, small_dlog,
)
from ec_group import Point, G, N, IDENTITY

PARAMS_FILE = "election_params.json"
BOARD_FILE = os.path.join("public", "board.jsonl")
SHARES_DIR = os.path.join("public", "shares")
RESULTS_FILE = os.path.join("public", "results.json")
CA_CERT = os.path.join("public", "ca_cert.pem")
GENESIS = "0" * 64


class BallotError(ValueError):
    pass


class BoardError(ValueError):
    pass


def params_digest(path=PARAMS_FILE):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def load_params(path=PARAMS_FILE):
    with open(path) as f:
        params = json.load(f)
    params["_h"] = Point.from_hex(params["h"])
    params["_digest"] = params_digest(path)
    return params


# ---------------------------------------------------------------------------
# Ballot validation (server checks 0-5; check 6 = one ballot per voter)
# ---------------------------------------------------------------------------
BALLOT_KEYS = {"voter_id", "ciphers", "proof", "signature"}


def validate_ballot(params, ballot):
    """Returns (voter_id, [(a, b), ...]) or raises BallotError naming the failed check."""
    if not isinstance(ballot, dict) or set(ballot) != BALLOT_KEYS:
        raise BallotError("Check 0 Failed: malformed ballot (missing or extra fields)")
    v_id, ciphers, proof, sig = (ballot[k] for k in ("voter_id", "ciphers", "proof", "signature"))
    if not (isinstance(v_id, str) and isinstance(sig, str) and isinstance(proof, dict)
            and isinstance(ciphers, list)
            and all(isinstance(c, list) and len(c) == 2 and all(isinstance(s, str) for s in c)
                    for c in ciphers)):
        raise BallotError("Check 0 Failed: malformed ballot (bad field types)")

    if v_id not in params["voters"]:
        raise BallotError("Check 1 Failed: unknown voter ID")

    msg = ballot_message(params["election_id"], v_id, ciphers, proof)
    if not ed_verify(params["voters"][v_id]["pk"], msg, sig):
        raise BallotError("Check 2 Failed: invalid Ed25519 signature")

    if len(ciphers) != len(params["candidates"]):
        raise BallotError(f"Check 3 Failed: expected {len(params['candidates'])} ciphertexts")

    try:
        cts = [(Point.from_hex(a), Point.from_hex(b)) for a, b in ciphers]
    except ValueError as e:
        raise BallotError(f"Check 4 Failed: ciphertext is not a valid group element ({e})")

    if not verify_vote(params["_h"], cts, proof, (params["election_id"], v_id)):
        raise BallotError("Check 5 Failed: invalid zero-knowledge proof")
    return v_id, cts


def empty_tally(params):
    return [(IDENTITY, IDENTITY) for _ in params["candidates"]]


def add_ballot(tally, cts):
    return [add_ct(t, c) for t, c in zip(tally, cts)]


# ---------------------------------------------------------------------------
# Bulletin board: append-only, hash-chained, every entry signed by the server.
# Each "ballot" entry doubles as the voter's signed receipt.
# ---------------------------------------------------------------------------
def entry_hash(index, prev, etype, body):
    return hashlib.sha256(canonical(
        {"index": index, "prev": prev, "type": etype, "body": body}).encode()).hexdigest()


class BulletinBoard:
    def __init__(self, path, signing_key):
        self.path, self.sk = path, signing_key
        self.entries = read_board(path) if os.path.exists(path) else []

    @property
    def head(self):
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, etype, body):
        index = len(self.entries)
        h = entry_hash(index, self.head, etype, body)
        entry = {"index": index, "prev": self.head, "type": etype, "body": body,
                 "hash": h, "sig": ed_sign(self.sk, h)}
        with open(self.path, "a") as f:
            f.write(canonical(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.entries.append(entry)
        return entry


def read_board(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def check_entry_signature(params, entry):
    """True if the entry's hash is correct and it is signed by the election server."""
    try:
        h = entry_hash(entry["index"], entry["prev"], entry["type"], entry["body"])
    except (KeyError, TypeError):
        return False
    return h == entry.get("hash") and ed_verify(params["server_pk"], h, entry.get("sig", ""))


def verify_board(params, path=BOARD_FILE, require_closed=True):
    """Re-checks the whole board from scratch. Returns
    {"ballots": [...], "tally": [...], "head": hash, "closed": bool}."""
    entries = read_board(path)
    if not entries:
        raise BoardError("board is empty")
    prev, seen, tally, closed = GENESIS, set(), empty_tally(params), False
    for i, e in enumerate(entries):
        if closed:
            raise BoardError(f"entry {i} appears after the close record")
        if e.get("index") != i or e.get("prev") != prev:
            raise BoardError(f"hash chain broken at entry {i}")
        if not check_entry_signature(params, e):
            raise BoardError(f"entry {i} has a bad hash or server signature")
        if i == 0:
            if e["type"] != "open" or e["body"] != {"election_id": params["election_id"],
                                                    "params_sha256": params["_digest"]}:
                raise BoardError("first entry must open THIS election with THESE parameters")
        elif e["type"] == "ballot":
            try:
                v_id, cts = validate_ballot(params, e["body"])
            except BallotError as err:
                raise BoardError(f"entry {i}: {err}")
            if v_id in seen:
                raise BoardError(f"entry {i}: second ballot from {v_id}")
            seen.add(v_id)
            tally = add_ballot(tally, cts)
        elif e["type"] == "close":
            if e["body"] != {"ballots": len(seen)}:
                raise BoardError("close record has the wrong ballot count")
            closed = True
        else:
            raise BoardError(f"entry {i}: unknown type {e['type']!r}")
        prev = e["hash"]
    if require_closed and not closed:
        raise BoardError("election is not closed yet: refusing to work on a partial tally")
    return {"ballots": sorted(seen), "tally": tally, "head": prev, "closed": closed}


# ---------------------------------------------------------------------------
# Trustee key generation transcript and decryption shares
# ---------------------------------------------------------------------------
def verification_key(params, j):
    return Point.from_hex(params["trustees"]["verification_keys"][str(j)])


def verify_dkg(params):
    """Anyone can check that h and each trustee's verification key come from the
    published commitments, and that each trustee proved knowledge of its secret."""
    t = params["trustees"]
    commits = {i: [Point.from_hex(c) for c in cs] for i, cs in t["commitments"].items()}
    for i, cs in commits.items():
        if len(cs) != t["threshold"]:
            return False
        if not schnorr_pok_verify("dkg-pok", cs[0], t["pok"][i], (params["election_id"], i)):
            return False
    if sum((cs[0] for cs in commits.values()), IDENTITY) != params["_h"]:
        return False
    for j in range(1, t["n"] + 1):
        Xj = IDENTITY
        for cs in commits.values():
            for k, C in enumerate(cs):
                Xj = Xj + pow(j, k, N) * C
        if Xj != verification_key(params, j):
            return False
    return True


def decrypt_context(params, head, j, k):
    return (params["election_id"], head, str(j), str(k))


def check_share_file(params, board_result, share):
    """Validates one trustee's published decryption shares against the board."""
    j = share["trustee_id"]
    if str(j) not in params["trustees"]["verification_keys"]:
        raise ValueError("unknown trustee")
    if share["board_head"] != board_result["head"]:
        raise ValueError("shares are for a different board")
    if share["tally"] != [ct_hex(c) for c in board_result["tally"]]:
        raise ValueError("shares are for a different aggregate ciphertext")
    Xj = verification_key(params, j)
    out = []
    for k, ((A, _), item) in enumerate(zip(board_result["tally"], share["shares"])):
        D = Point.from_hex(item["D"], allow_identity=True)
        if not dleq_verify("decrypt", G, Xj, A, D, item["proof"], decrypt_context(params, board_result["head"], j, k)):
            raise ValueError(f"bad decryption proof for candidate {k}")
        out.append(D)
    if len(out) != len(params["candidates"]):
        raise ValueError("wrong number of shares")
    return out


def combine_shares(params, board_result, shares_by_trustee):
    """Lagrange-combine >= threshold verified shares and recover the counts."""
    t = params["trustees"]["threshold"]
    ids = sorted(shares_by_trustee)[:t]
    if len(ids) < t:
        raise ValueError(f"need {t} valid trustee shares, have {len(ids)}")
    lam = lagrange_at_zero(ids)
    counts = {}
    for k, (cand, (_, B)) in enumerate(zip(params["candidates"], board_result["tally"])):
        xA = sum((lam[j] * shares_by_trustee[j][k] for j in ids), IDENTITY)
        counts[cand] = small_dlog(B - xA, len(board_result["ballots"]))
    return counts, ids


def load_share_files(directory=SHARES_DIR):
    if not os.path.isdir(directory):
        return []
    files = sorted(f for f in os.listdir(directory) if f.endswith(".json"))
    out = []
    for name in files:
        with open(os.path.join(directory, name)) as f:
            out.append((name, json.load(f)))
    return out
