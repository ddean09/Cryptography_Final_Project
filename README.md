# secure-evm-final

An end-to-end verifiable electronic voting demo. Votes are encrypted, added up
**while still encrypted**, and only the final totals are ever decrypted, by a
quorum of trustees. Anyone can re-check every step from public files.

This is the successor to `../secure-evm`. It upgrades the cryptography, fixes the
weaknesses found in the attack research, and adds 7 new attack scripts (11 total).
The research behind it is in `docs/research_report.md`.

## Quick start

```bash
pip install -r requirements.txt      # only needs `cryptography` (>= 41)
bash run_demo.sh                     # full election + every attack, ~1 minute
```

Manual run:

```bash
python3 setup_election.py
python3 server.py                    # Ctrl+C closes the election
python3 voter.py --id voter_1 --choice 0            # 0=Alice 1=Bob 2=Carol
python3 voter.py --id voter_2 --choice 1 --audit    # Benaloh check, not cast
python3 trustee.py --id 1 && python3 trustee.py --id 3   # any 2 of 3
python3 tally.py
python3 verify.py                    # anyone can run this
python3 verify.py --receipt receipts/voter_1.json
```

## Algorithms used, and how they work

| Job | Algorithm | Old project |
|---|---|---|
| Encrypting votes | Exponential ElGamal on the **P-256 elliptic curve** | ElGamal mod a 1024-bit prime |
| Proving a ballot is valid | **Zero-knowledge proofs** (CDS OR-proof + Chaum-Pedersen) with **strong Fiat-Shamir** (SHA-512) | same proofs, SHA-256, weaker hash inputs |
| Voter and server signatures | **Ed25519** | Schnorr with random nonces |
| Who can decrypt | **2-of-3 threshold ElGamal**, keys made by a **distributed key generation (Pedersen DKG)** | one trustee holds the whole key |
| Network | **TLS 1.3** pinned to the election's CA | plain TCP |
| Public record | **Hash-chained, signed bulletin board** (SHA-256 + Ed25519) | none |

**Elliptic-curve ElGamal (P-256).** The election public key is a point `h = x·G`
on a curve. To encrypt a vote `m` (0 or 1) you pick a random `r` and publish
`(r·G, m·G + r·h)`. Without `x` this looks like two random points. Adding two
ciphertexts point-by-point adds the votes inside them. So the server sums every
ballot without opening any, and only the final sum is decrypted. Why P-256: it
gives ~128-bit security with 256-bit keys. The old 1024-bit prime gave about 80
bits, and the same prime is shared by many systems, which makes it a target for
Logjam-style precomputation. Elliptic curves also have no "number field sieve"
shortcut, the method that broke Moscow's 2019 keys in minutes.

**Zero-knowledge proofs.** Each ballot proves "every slot holds 0 or 1, and the
slots add up to exactly 1" without revealing which slot holds the 1. The
"0 or 1" part is an OR-proof: the voter really proves the true case and
convincingly simulates the false one, and the verifier can't tell which is
which. **Strong Fiat-Shamir** turns these proofs into a single message by
hashing everything: the curve, the election key, the ciphertexts, the
commitments, and the election and voter IDs. Leaving any of these out of the
hash is exactly what broke Helios (2012) and the Swiss Post system (2019).
Attack 8 shows why.

**Ed25519 signatures.** Each voter signs their whole ballot, and the server signs
every bulletin-board entry. Ed25519 derives its secret per-signature nonce from the
key and the message instead of from a random number generator, so a bad RNG can
never leak the key (attack 9).

**Threshold decryption + DKG.** The 3 trustees each invent a random polynomial
and share points of it with each other (Feldman verifiable secret sharing). The
election key `x` is the sum of their secrets, but nobody ever holds `x`.
Any 2 trustees can decrypt the final tally together, each publishing a partial
decryption with a Chaum-Pedersen proof that it is correct. One trustee alone
learns nothing.

**TLS 1.3 + signed receipts.** TLS hides who is voting from eavesdroppers and
stops tampering in transit. The voter only trusts the election's own CA
certificate. When a ballot is accepted, the server returns the signed board
entry as a receipt, so a voter can later prove "my ballot was accepted" if it's
missing from the board.

**Bulletin board.** An append-only log in which each entry contains the hash of
the previous one and is signed by the server. Trustees and `verify.py` rebuild
the tally from this log themselves, so nobody has to trust the server's
arithmetic.

## Server checks

| # | Check | Stops |
|---|---|---|
| 0 | Exact ballot structure, no extra fields | hidden receipt channels |
| 1 | Voter is registered | outsiders |
| 2 | Ed25519 signature over (election, voter, ciphertexts, proof) | forgery, tampering, malleability |
| 3 | One ciphertext per candidate | malformed ballots |
| 4 | Every point is on the curve and not the identity | invalid-point tricks, r = 0 "transparent" ballots |
| 5 | Zero-knowledge proofs | stuffing, over/negative voting, ballot copying |
| 6 | One ballot per voter (atomic with the board append) | double voting, replay, races |

## Attacks

| # | Script | Attack | Result |
|---|---|---|---|
| 1 | `attack1_eavesdrop.py` | Network eavesdropper | Sees only TLS ciphertext |
| 2 | `attack2_malicious_ballot.py` | Stuffing, over-voting, negative votes | Rejected, check 5 |
| 3 | `attack3_replay_tamper_copy.py` | Forge, impersonate, replay, flip a vote, copy a ballot | Rejected, checks 1/2/5/6 |
| 4 | `attack4_double_vote.py` | 8 simultaneous ballots + a late one | Exactly 1 accepted |
| 5 | `attack5_vote_selling.py` | Receipts for vote buying | r=0 / hidden fields rejected; **keeping r still works (known limit)** |
| 6 | `attack6_trustee_oracle.py` | Malicious server tricks trustees into decrypting one vote | Refused (min ballots, signatures, closed board, one board per election) |
| 7 | `attack7_mitm_fake_ack.py` | MITM drops the ballot, fakes "ACCEPTED" | TLS pin + signed receipt catch it |
| 8 | `attack8_weak_fiat_shamir.py` | Forged proofs against weak hashes | Weak verifiers fooled; project verifier rejects |
| 9 | `attack9_nonce_reuse.py` | Repeated signature nonce leaks the key | Key recovered from Schnorr; Ed25519 immune |
| 10 | `attack10_small_group.py` | Group too small: steal the election key | Toy key broken in <1 s; P-256 ~10^24 years |
| 11 | `attack11_slowloris.py` | Tie up the server with idle connections | Brief outage, recovers after timeouts |

## Known limitations (honest list)

* **Not receipt-free** (attack 5d). A voter can keep their randomness and prove
  their vote to a buyer. Fixes are heavy: server re-randomization with proofs,
  JCJ/Civitas fake credentials, revoting.
* **No coercion resistance.** Someone watching the voter can still force a choice.
* **Small elections leak.** With 5 voters the result itself can reveal votes,
  e.g. if everyone picks the same candidate. `min_ballots` only prevents the worst cases.
* **The DKG runs in one process** for the demo. In real use each trustee runs on
  its own machine.
* **Pure-Python curve math is not constant time** (timing side channels). Use a
  hardened library in production.
* **The server knows who voted** (not how). Hiding that needs anonymous
  credentials or mix-nets.
* **The voting client is trusted.** The Benaloh `--audit` mode lets a voter spot-check it.
* **Not post-quantum.** A large quantum computer could break both ElGamal and
  Ed25519. Ballots are public forever, so "harvest now, decrypt later" applies.

## References

| Paper | Link | Year | What the pipeline took from it |
|---|---|---|---|
| A Secure and Optimally Efficient Multi-Authority Election Scheme (Cramer, Gennaro, Schoenmakers) | https://doi.org/10.1007/3-540-69053-0_9 | 1997 | The core design: one ElGamal ciphertext per candidate, ballots added together while encrypted, and only the final sum decrypted by several authorities. |
| Helios: Web-based Open-Audit Voting (Adida) | https://static.usenix.org/event/sec08/tech/full_papers/adida/adida.pdf | 2008 | The open-audit model: a public record of every ballot, which anyone can check with `verify.py`. |
| Simple Verifiable Elections (Benaloh) | https://www.usenix.org/legacy/event/evt06/tech/full_papers/benaloh/benaloh.pdf | 2006 | The cast-or-audit challenge, run with `voter.py --audit`: the client opens an encrypted ballot instead of casting it, so the voter can catch a cheating client. |
| Proofs of Partial Knowledge and Simplified Design of Witness Hiding Protocols (Cramer, Damgård, Schoenmakers) | https://doi.org/10.1007/3-540-48658-5_19 | 1994 | The OR-proof showing that each candidate slot holds 0 or 1 without revealing which. |
| Wallet Databases with Observers (Chaum, Pedersen) | https://doi.org/10.1007/3-540-48071-4_7 | 1992 | The equality-of-discrete-log proof. It proves that a ballot's slots sum to exactly 1 and that each trustee's partial decryption is correct. |
| A Practical Scheme for Non-Interactive Verifiable Secret Sharing (Feldman) | https://doi.org/10.1109/SFCS.1987.4 | 1987 | Public commitments to each trustee's polynomial, so each trustee can check the key share it receives during key generation. |
| A Threshold Cryptosystem without a Trusted Party (Pedersen) | https://doi.org/10.1007/3-540-46416-6_47 | 1991 | Distributed key generation: 3 trustees jointly create the election key, nobody ever holds `x`, and any 2 can decrypt (2-of-3). |
| How not to Prove Yourself: Pitfalls of the Fiat-Shamir Heuristic and Applications to Helios (Bernhard, Pereira, Warinschi) | https://eprint.iacr.org/2016/771 | 2012 | Strong Fiat-Shamir: every proof hash covers the curve, the election key, the ciphertexts and the commitments. Attack 8 shows how a weak hash fails. |
| Weak Fiat-Shamir Attacks on Modern Proof Systems (Dao, Miller, Wright, Grubbs) | https://eprint.iacr.org/2023/691 | 2023 | Evidence that weak Fiat-Shamir hashing is still a common bug. It led to auditing every challenge hash for the full statement. |
| How Not to Prove Your Election Outcome (Haines, Lewis, Pereira, Teague) | https://openprivacy.ca/research/HowNotToProveYourElectionOutcome-IEEESP2020/ | 2020 | The trustee decryption proofs hash the full statement, and the pipeline uses only the standard P-256 generator, so the parameters have no hidden trapdoor. |
| Attacking and Fixing Helios: An Analysis of Ballot Secrecy (Cortier, Smyth) | https://doi.org/10.1109/CSF.2011.27 | 2011 | The election ID and voter ID are hashed into every proof, which blocks ballot copying. Tested by attack 3. |
| Breaking the Encryption Scheme of the Moscow Internet Voting System (Gaudry, Golovnev) | https://arxiv.org/abs/1908.05127 | 2019 | Motivated moving from a small prime group to P-256. Attack 10 recreates the small-group key theft. |
| Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice (Adrian et al.) | https://weakdh.org/imperfect-forward-secrecy.pdf | 2015 | Why the shared 1024-bit Oakley prime from the old project was dropped: its precomputation makes it a nation-state target. |
| Comparing the Difficulty of Factorization and Discrete Logarithm: a 240-digit Experiment (Boudot et al.) | https://eprint.iacr.org/2020/697 | 2020 | The current discrete-log record (795 bits), used to size the group: ~128-bit security from P-256. |
| High-Speed High-Security Signatures (Bernstein, Duif, Lange, Schwabe, Yang) | https://ed25519.cr.yp.to/ed25519-20110926.pdf | 2011 | Ed25519 for voter ballot signatures and server signatures on bulletin-board entries. |
| Minerva: The Curse of ECDSA Nonces (Jančár et al.) | https://eprint.iacr.org/2020/728 | 2020 | Why signatures use deterministic Ed25519 nonces instead of random ones. Attack 9 recovers a key from a reused nonce. |
| Clash Attacks on the Verifiability of E-Voting Systems (Küsters, Truderung, Vogt) | https://eprint.iacr.org/2012/116 | 2012 | Each voter gets a signed receipt tied to their own hash-chained board entry, and `verify.py --receipt` checks it. |
| The Cloudier Side of Cryptographic End-to-end Verifiable Voting: A Security Analysis of Helios (Chang-Fong, Essex) | https://doi.org/10.1145/2991079.2991106 | 2016 | `verify.py` rebuilds the tally from the board and checks every proof rather than trusting published results. The server fully validates a ballot before appending it. |
| The New South Wales iVote System: Security Failures and Verification Flaws in a Live Online Election (Halderman, Teague) | https://arxiv.org/abs/1504.05646 | 2015 | TLS 1.3 pinned to the election's own CA, since verification is only as strong as the delivery channel. Tested by attack 7. |
| A Comprehensive Analysis of Game-Based Ballot Privacy Definitions (Bernhard, Cortier, Galindo, Pereira, Warinschi) | https://eprint.iacr.org/2015/255 | 2015 | The result itself can leak votes in small elections. This led to the `min_ballots` rule and the small-election item under Known limitations. |
| Coercion-Resistant Electronic Elections (Juels, Catalano, Jakobsson) | https://eprint.iacr.org/2002/165 | 2005 | Not implemented. Cited as the fix for the documented receipt-freeness and coercion limits (attack 5d). |
