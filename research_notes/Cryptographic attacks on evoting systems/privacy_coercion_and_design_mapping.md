# Privacy, coercion and receipt-freeness attacks on E2E-verifiable voting, mapped onto secure-evm-elgamal

Scope: (A) a cited catalog of privacy and coercion attack classes and how real systems position themselves; (B) an attack-by-attack assessment of `/home/ddean/secure-evm/secure-evm-elgamal/` with file:line references, plus proposed new attack-demo scripts. No files in the demo directory were modified. All code claims below come from reading the source. Claims tagged "[verified in sim]" were also executed against a **copy** of `crypto_utils.py` in a scratch directory (`/tmp/claude-1002/s/906622054205/scratchpad/sim/check.py`).

---

## Q1. Receipt-freeness, coercion-resistance and vote-selling: what are the attack classes?

### Takeaway
Ballot privacy alone is not enough. If a voter can **prove** how they voted (a receipt), votes can be bought. If a coercer can also **interact** with the voter (demand keys, demand abstention, demand a pattern), the system needs coercion-resistance in the JCJ sense. In randomized-encryption schemes such as ElGamal, the encryption randomness `r` is itself a receipt: revealing `(m, r)` lets anyone re-encrypt and check the ciphertext.

### Cited Findings
- **Receipts break privacy.** Benaloh and Tuinstra (STOC 1994, pp. 544–553) gave "the first verifiable secret-ballot election protocols in which participants are unable to prove to others how they voted". The motivation is that a receipt shown to another party nullifies vote privacy. — [Benaloh & Tuinstra 1994, MSR page](https://www.microsoft.com/en-us/research/?p=151051); [dblp](https://dblp1.uni-trier.de/rec/conf/stoc/BenalohT94.html)
- **The original receipt-free protocol was not receipt-free.** Hirt and Sako later showed that the Benaloh–Tuinstra multi-authority homomorphic scheme was not receipt-free, contrary to its claim. Niemi and Renvall independently pointed out in 1994 that a voter could prove their vote to a third party after the election. — [Jonker/Pang/Mauw survey, cs.ou.nl](https://cs.ou.nl/members/hugo/papers/csr13.pdf); [Springer LNCS 3-540-45539-6_38 (Hirt–Sako)](https://unpaywall.org/10.1007%2F3-540-45539-6_38)
- **Randomness as receipt (ElGamal).** In exponential ElGamal, `c = (g^r, g^m h^r)` is a deterministic function of the public key `h`, the vote `m` and the randomness `r`. A voter who keeps `r` can hand `(m, r)` to a buyer, who recomputes `c` and compares it with the published or sniffed ciphertext. This is the receipt mechanism that Hirt–Sako-style re-randomization is designed to remove. — [cs.ou.nl survey](https://cs.ou.nl/members/hugo/papers/csr13.pdf). The same check was confirmed in code for this demo [verified in sim, test 3].
- **JCJ coercion-resistance.** Juels, Catalano and Jakobsson (ePrint 2002/165; WPES 2005) define a scheme as coercion-resistant "if it is infeasible for the adversary to determine whether a coerced voter complies with the demands". The adversary may demand a particular vote, demand abstention, or demand the voter's secret keys. — [ePrint 2002/165](https://eprint.iacr.org/2002/165); [EPFL copy](https://moodlearchive.epfl.ch/2020-2021/pluginfile.php/2866690/mod_resource/content/1/jcj.pdf)
- **Fake credentials.** JCJ lets a voter generate fake credentials that look identical to real ones, but votes cast with them are silently discarded during tallying. TRIP (arXiv 2202.06692) targets JCJ's deployment weaknesses: a registrar that keeps real credentials, and making real and fake credentials indistinguishable after the voter leaves the booth. A 2024 user study (arXiv 2404.12075) reports that 96% of 120 participants understood how to use fake credentials. — [ePrint 2002/165](https://eprint.iacr.org/2002/165); [TRIP arXiv 2202.06692](https://arxiv.org/pdf/2202.06692.pdf); [arXiv 2404.12075](https://arxiv.org/pdf/2404.12075.pdf)
- **Re-voting as an alternative.** Achenbach et al. (USENIX JETS 2015) propose deniable re-voting. They note that JCJ allows re-voting, "however not deniably". — [USENIX JETS 0302](https://www.usenix.org/system/files/jets/issues/0302/overview/jets_0302-achenbach.pdf)
- **Civitas** (Clarkson, Chong & Myers, IEEE S&P 2008, pp. 354–368) implements JCJ. It is described as "the first electronic voting system that is coercion-resistant, universally and voter verifiable, and suitable for remote voting", and it requires that voters cannot prove whether or how they voted even while interacting with the adversary during voting. — [Civitas paper](https://web.eecs.umich.edu/~bchandra/courses/papers/Clarkson_Civitas.pdf); [Cornell TR](https://ecommons.cornell.edu/bitstream/handle/1813/7875/civitas-tr.pdf?sequence=5)
- **Forced abstention** is a distinct attack: the adversary detects whether the victim complied with a demand to abstain, for example by checking whether the voter's identity or credential appears on a public list. Later work reports forced-abstention attacks against specific constructions and suggests noise or dummy ballots as a mitigation. — [Glasgow eprint 393996](https://eprints.gla.ac.uk/393996/1/393996.pdf); [Caveat Coercitor](https://orbilu.uni.lu/bitstream/10993/25425/1/Caveat%20Coercitor.pdf)
- **Italian / pattern / ballot-as-signature attack.** Di Cosmo (2007) describes coercion techniques "used in real elections to nullify anonymity" by exploiting multiple-choice ballots: the coercer assigns each voter a unique pattern of choices and then looks for it among published ballots. The paper argues that the same attack applies to US-style elections. The name "Italian attack" is used in later papers for pattern-voting coercion in preferential and STV ballots. — [Di Cosmo 2007, HAL](https://hal.archives-ouvertes.fr/hal-00142440); [dicosmo.org](https://www.dicosmo.org/Publications/BallotSignature2007.html); [Culnane et al., arXiv 1805.02202](https://arxiv.org/pdf/1805.02202); [Willemson et al., mark detection](https://research.cyber.ee/~jan/publ/markdetection-opt.pdf)

### Inferences
- The attack classes form a ladder from weaker to stronger adversaries:
  1. Passive privacy: can an observer learn the vote?
  2. Receipt-freeness: can a *willing* voter prove the vote?
  3. Coercion-resistance: can an *interacting* coercer force a vote, an abstention, or a randomized vote, or take the credential?

  A design can satisfy level 1 and fail levels 2 and 3. That is the position of the demo system and of Helios.
- The ballot-as-signature attack needs a large ballot space. A single race with 3 candidates and a one-hot ballot leaves essentially no room for patterns. In real systems, though, any free-form field (write-ins, extra JSON keys, padding) restores that room.

### Gaps
- I did not retrieve the full Hirt–Sako text. The ElGamal randomness-as-receipt point is stated from the survey and from first principles, and verified in code, rather than quoted.
- I found no source that definitively establishes where the name "Italian attack" comes from.

---

## Q2. Malicious clients, the Benaloh challenge, clash attacks, metadata and small-electorate tally leakage

### Takeaway
The client that encrypts is a single point of failure for both integrity and privacy. The Benaloh cast-or-audit challenge detects a cheating client only probabilistically, and only if voters actually audit and randomize when they do. Clash attacks show that "my receipt is on the board" proves nothing if receipts can be shared across voters. Even a perfectly encrypted election leaks individual votes when the electorate is tiny or the result is unanimous.

### Cited Findings
- **Benaloh challenge.** Benaloh (USENIX EVT 2007) frames the problem as "ballot casting assurance". Voters can challenge, or audit, an encrypted ballot before casting it. This gives substantial integrity without assurance on every single ballot. — [Benaloh EVT'07](https://static.usenix.org/events/evt07/tech/full_papers/benaloh/benaloh.pdf)
- **Limits of the Benaloh challenge.** Culnane and Teague model it as an inspection game and show there is no Nash equilibrium in deterministic strategies, so rational voters must randomize. Later work (Springer 2023, "Pretty Good Strategies for Benaloh Challenge", arXiv 2307.03258) argues that simple auditing strategies still keep it useful under a Stackelberg framing. — [arXiv 2307.03258](https://arxiv.org/pdf/2307.03258); [Springer 978-3-031-43756-4_7](https://link.springer.com/chapter/10.1007/978-3-031-43756-4_7)
- **Malicious-client re-voting attack (Estonia).** An IACR 2021 paper describes an attack on Estonian i-voting that exploits the re-voting option. It only requires compromising the voting client, not the mobile verification app or the servers. Older analyses note that malware can capture the ID-card PIN and silently re-vote. — [ePrint 2021/1098](https://eprint.iacr.org/2021/1098); [Springer 2025 chapter](https://link.springer.com/chapter/10.1007/978-3-032-05036-6_12)
- **Verification step leaks the vote.** Analysis of the Estonian verification app found that verification ends by showing the plaintext vote on the second device, so that device learns the voter's choice. — [arXiv 1612.00668](https://arxiv.org/pdf/1612.00668)
- **Clash attacks.** Küsters, Truderung and Vogt (IEEE S&P 2012, pp. 395–409) show that a voting machine or authority can give **different voters the same receipt**. Each voter finds "their" ballot on the bulletin board, while the authority stuffs the freed slots. The attack applies to ThreeBallot, VAV, Wombat and a variant of Helios. — [ePrint 2012/116](https://eprint.iacr.org/2012/116)
- **Individual plus universal verifiability is not enough.** The same group argues (S&P 2011) that individual and universal verifiability together do not guarantee overall verifiability. — [ePrint 2011/517](https://ia.cr/2011/517)
- **Metadata and re-vote detection.** A recent analysis of Estonia notes that re-voting protects against coercion only if the number and timing of a voter's submissions stay hidden. It reports that a 2024 Estonian Academy of Sciences cybersecurity committee risk analysis listed 31 i-voting risks, none of which covered re-vote detection via eID logs. — [Springer 978-3-032-05036-6_12](https://link.springer.com/chapter/10.1007/978-3-032-05036-6_12)
- **Small electorates and tally leakage.** Caselli and Falco (2019 working paper) show that low voter density per Italian polling station, where per-station counts are published, harms voter anonymity. This is an empirical instance of exact-count leakage. — [Univ. Trento WP 2019/08](https://www.economia.unitn.it/2840/your-vote-is-no-secret-how-low-voter-density-harms-voter-anonymity-and-biases-elections-in)
- **Formal treatment of result leakage.** The BPRIV SoK separates what the *protocol* leaks from what the *result function* leaks ("strong consistency"). Leakage from the result itself, such as unanimity or exact per-candidate counts, is explicitly out of scope of protocol privacy and must be handled by entropy-based analysis of the result function. — [Bernhard et al., S&P 2015 / ePrint 2015/255](https://eprint.iacr.org/2015/255)

### Inferences
- With 5 voters and 3 candidates, each outcome follows directly from the definitions:
  - A unanimous 5-0-0 result reveals every vote.
  - A 4-1-0 result tells each of the four majority voters exactly how the fifth voted.
  - A coerced voter can be "checked" if the coercer controls the other 4 votes, which is very cheap at n=5.

  No protocol-level fix removes this leakage.
- "Metadata deanonymization" in this demo is mostly about voter IDs in cleartext and the timing of each connection (see Q5). I found no paper specific to TCP timing in a single-server design, so treat this as an engineering inference.

### Gaps
- The request named Kiayias et al. on the Benaloh challenge. My search did not surface a specific Kiayias paper analyzing cast-or-audit limits. The Kiayias–Zacharias–Zhang "E2E Verifiable Elections in the Standard Model" work is about verifiability without a random oracle, not the Benaloh challenge. Not confirmed.
- I found no primary source on traffic-analysis deanonymization of remote e-voting (Tor-style timing correlation). This is a literature gap in my search, not a confirmed absence.

---

## Q3. Formal privacy definitions, ballot copying and weak Fiat-Shamir

### Takeaway
BPRIV (with strong consistency and strong correctness) is the accepted game-based ballot-privacy definition. Ballot copying (Cortier–Smyth) and weak Fiat-Shamir (Bernhard–Pereira–Warinschi; Haines et al. on SwissPost) are the two canonical ways that real systems failed it. Both are fixed by **binding everything into the challenge hash**: the statement (ciphertext and public key), the commitments, and the voter identity or context.

### Cited Findings
- **BPRIV.** Bernhard, Cortier, Galindo, Pereira and Warinschi, "SoK: A Comprehensive Analysis of Game-Based Ballot Privacy Definitions", IEEE S&P 2015, pp. 499–516, DOI 10.1109/SP.2015.37. The SoK finds that no prior game-based definition was satisfactory and introduces BPRIV together with "strong consistency", which expresses that tallying leaks nothing beyond the result. BPRIV plus strong consistency plus strong correctness implies simulation-based security. — [S&P 2015 PDF](https://www.ieee-security.org/TC/SP2015/papers-archived/6949a499.pdf); [ePrint 2015/255](https://eprint.iacr.org/2015/255)
- **Ballot copying / replay.** Cortier and Smyth (CSF 2011; JCS 2013) exploit Helios's lack of ballot independence. The adversary replays a voter's ballot, or a malleated variant, under the adversary's own identity, and the published tally then reveals the target's vote. They demonstrated it on Helios and assessed it as a real threat for French legislative elections. Proposed fixes: discard replayed ballots, or bind voter IDs to ballots. — [Cortier–Smyth CSF'11](https://lsv.ens-paris-saclay.fr/Projects/anr-avote/PUBLIS/CS-csf11.pdf); [LORIA page](https://members.loria.fr/VCortier/files/Publications/b2hd-JCS2012-Ben.html)
- **Weak vs strong Fiat-Shamir.** Bernhard, Pereira and Warinschi, "How not to prove yourself", ASIACRYPT 2012 (LNCS 7658, pp. 626–643; extended ePrint 2016/771). Weak FS hashes only the commitment, while strong FS hashes the commitment **and the statement**. When provers choose statements adaptively, weak FS yields unsound proofs. The weak FS used in Helios "opens several possible security breaches". Strong-FS Helios achieves non-malleable encryption and ballot privacy. — [ePrint 2016/771](https://eprint.iacr.org/2016/771); [Springer chapter](https://rd.springer.com/chapter/10.1007/978-3-642-34961-4_38)
- **SwissPost/Scytl sVote.** Haines, Lewis, Pereira and Teague, "How not to prove your election outcome", IEEE S&P 2020. Several independent cryptographic errors let a cheating authority fake a proof of a correct outcome after manipulating votes. These include a weak Fiat-Shamir implementation that allowed false decryption proofs, and a shuffle-proof trapdoor found independently by Haines and by Haenni. The program was suspended after a third critical flaw affecting individual verifiability. — [openprivacy.ca](https://openprivacy.ca/research/HowNotToProveYourElectionOutcome-IEEESP2020/); [author PDF](https://sarahjamielewis.com/evoting/HowNotToProveElectionOutcome.pdf); [NTNU open access](https://ntnuopen.ntnu.no/ntnu-xmlui/bitstream/handle/11250/2723423/main.pdf)

### Inferences
- The demo's practice of hashing `"bit"`/`"sum"`, then `context=(election_id, voter_id)`, then the ciphertext `a, b`, then the commitments follows the "strong FS + identity binding" fix from both lines of work. The only missing statement element is the public key `h` (and the group parameters). See Q5 for an assessment of how much that matters.

### Gaps
- I did not reproduce BPW's exact Helios forgery equations. That forgery uses Helios's explicit-commitment proof representation, which differs from this demo's compact `(c, z)` representation, so it should not be ported naively (see Q5, item 1).

---

## Q4. Positions of real systems (Helios, Estonia, Switzerland)

### Takeaway
No deployed remote system claims full JCJ coercion-resistance:
- **Helios** explicitly does not try to.
- **Estonia** relies on re-voting (last vote counts) plus in-person override.
- **Switzerland** relies on return codes for cast-as-intended. Its coercion and vote-buying handling has been criticized by an auditor.

### Cited Findings
- **Helios.** Adida, "Helios: Web-based Open-Audit Voting", USENIX Security 2008, pp. 335–348. Helios "does not attempt to solve the coercion problem". It targets "low-coercion" settings such as student governments, clubs and open-source communities, and favors simplicity and public auditability. A 2016 evaluation notes that the authors even implemented a "coerce me" button, and concludes that Helios is not appropriate for high-stakes elections. — [Adida 2008 PDF](https://static.usenix.org/event/sec08/tech/full_papers/adida/adida.pdf); [USENIX page](https://www.usenix.org/conference/17th-usenix-security-symposium/helios-web-based-open-audit-voting); [arXiv 1602.02509](https://arxiv.org/pdf/1602.02509)
- **Helios and replay.** One source states that the Cortier–Smyth fixes were not adopted by Helios at the time. This is unconfirmed for today's Helios. — [Carleton comps summary](https://cs.carleton.edu/cs_comps/2021/votingmachines/final-results/cortier.html)
- **Estonia.**
  - Voters may re-vote during advance voting and only the last vote counts. This is the main coercion defense, and it depends on hiding re-vote count and timing.
  - The 2016 evaluation calls remote voting "inherently sensitive to coercion, though somewhat mitigated by the possibility to vote again".
  - A 2013-era observer report recommended discontinuing i-voting. The system was redesigned in 2017. I did not verify whether older findings were fixed.
  — [Springer 2025 chapter](https://link.springer.com/chapter/10.1007/978-3-032-05036-6_12); [arXiv 1602.02509](https://arxiv.org/pdf/1602.02509); [ePrint 2021/1098](https://eprint.iacr.org/2021/1098)
- **Switzerland (Swiss Post).**
  - The first independent examination (Federal Chancellery media release, 2022) found improvements but further development needed, including issues in the cryptographic protocol meant to ensure verifiability while preserving vote secrecy.
  - Auditor Bryan Ford criticized excluding coercion and vote-buying from scope.
  - Return-code voting gives each voter a paper sheet of secret per-candidate codes.
  - The latest examination report I found (Orange Cyberdefense, dated 16 Dec 2025) covers infrastructure and operations only.
  — [admin.ch media release](https://admin.ch/gov/en/start/documentation/media-releases.msg-id-88085.html); [admin.ch attachment 71148](https://www.newsd.admin.ch/newsd/message/attachments/71148.pdf); [Orange Cyberdefense report 2025](https://www.bk.admin.ch/dam/bk/en/dokumente/pore/E_Voting/Examination_reports_January_2026/Scope%203%20(Post)%20Final%20Report%20Orange%20Cyberdefense%2016.12.2025.pdf.download.pdf/Scope%203%20(Post)%20Final%20Report%20Orange%20Cyberdefense%2016.12.2025.pdf)

### Inferences
- The demo's "first ballot counts, later ones rejected" policy (server.py:104–107) is the **opposite** of Estonia's policy. It helps a coercer who gets to the credential or the voting session first, and it gives the voter no way to override a coerced vote.

### Gaps
- I could not confirm a 2023 Federal Chancellery document specifically on coercion. The date of Ford's criticism is not shown in the search snippet.

---

## Q5. How does secure-evm-elgamal fare against each attack class? (file:line assessment)

### Takeaway
The demo is solid on **ballot-validity integrity**:
- strong-ish Fiat-Shamir with length-prefixed hashing and voter/election context;
- subgroup checks;
- signature over the full ballot;
- atomic double-vote check.

It is weak or undefended on everything that needs **distributed trust, public verifiability or coercion-resistance**:
- a single trustee who can decrypt any ciphertext;
- no bulletin board and no decryption proof;
- the voter's randomness works as a receipt, and r=0 "transparent" ballots are accepted;
- plain TCP exposes voter IDs and lets a MITM drop ballots and fake "ACCEPTED";
- a 1024-bit group.

### Verified facts about the code
- The group is RFC 2409 Oakley Group 2, 1024-bit, `G=2`, `Q=(P-1)/2` (crypto_utils.py:6–15). P equals the RFC 2409 Group 2 prime. P and Q are prime, `P mod 8 = 7` so 2 is a quadratic residue, and `2^Q ≡ 1`, so g generates the order-Q subgroup [verified in sim, test 1].
- `hash_to_int` length-prefixes each `str(arg)` and reduces SHA-256 mod Q (crypto_utils.py:18–26).
- **The bit-proof challenge** is `H("bit", election_id, voter_id, a, b, A0, B0, A1, B1)` (crypto_utils.py:125, 140). **The sum-proof challenge** is `H("sum", ctx, A, B, t1, t2)` (crypto_utils.py:149, 161). **`h`, `P` and `G` are not hashed** (confirmed).
- **Schnorr:** `e = H(R, msg)` (crypto_utils.py:50–55). The signer's public key is not hashed (no key-prefixing), and the nonce comes from `secrets` (crypto_utils.py:29–30).
- **Signed message:** canonical JSON of `{election_id, voter_id, ciphers, proof}` (crypto_utils.py:68–75).
- **Server check order:**
  1. registry (server.py:81)
  2. signature (server.py:85–87)
  3. count (server.py:90)
  4. subgroup (server.py:95)
  5. ZKP with context `(election_id, v_id)` (server.py:99)
  6. double vote plus homomorphic add, under a lock (server.py:104–111)
- The server keeps only the running aggregate, not individual ballots (server.py:25–26, 108–111). It writes `tally.json` on Ctrl+C (server.py:138–145). There is no bulletin board.
- `server.py:16` loads `P, G, Q` from JSON, but the verification functions use crypto_utils' module constants. The params `h` is never checked to be a subgroup element (server.py:17).
- **Trustee:** reads `x` from stdin (trustee.py:8). It decrypts whatever is in `tally.json` with no checks (trustee.py:10–19). It brute-forces the log up to 10 and, on failure, **prints `11 votes` silently** (trustee.py:22–29) [verified in sim, test 8]. Candidate names are hard-coded (trustee.py:14). There is no proof of correct decryption.
- **setup_election.py:** prints `x` to stdout (setup_election.py:40). Voter secret keys go to `keys/*.json` with mode 0600 (setup_election.py:23–26). The demo directory also contains a `keys/` folder and `tally.json` from a previous run.
- **Transport:** plain TCP on 127.0.0.1:5050 (server.py:9–10, voter.py:38–43). The server's `ACCEPTED` reply is unauthenticated (server.py:114).

### Attack-class assessment

| # | Attack class | Status | Evidence (file:line) and reasoning |
|---|---|---|---|
| 1 | Weak Fiat-Shamir (statement not hashed) | **Partially defended** | Ciphertext `(a,b)`, all commitments and context are hashed (crypto_utils.py:125, 140, 149, 161). Public key `h` and group params are not. Per BPW 2012, strong FS should hash the full statement, which includes `h`. Practical risk is low because `h` is fixed in election_params.json before any ballot and the server always verifies with that `h` (server.py:17, 99). Exploiting the omission needs an adversary who picks or changes `h` after proofs exist, such as a malicious setup or a proof reused under a different key. Inference: in the compact `(c,z)` representation, where the verifier recomputes commitments from `h`, I could not derive a fixed-`h` forgery. Fix anyway by adding `P, G, h` to every hash. |
| 2 | Fiat-Shamir missing commitments | **Defended** | Commitments are recomputed and hashed. A variant that drops `t1,t2` from the sum hash accepts a 3-vote `[1,1,1]` ballot; the real code rejects it [verified in sim, test 5]. |
| 3 | Ballot copying / replay (Cortier–Smyth) | **Defended (for proofs)** | `voter_id` is in every challenge (server.py:99; crypto_utils.py:125, 149). Copying a full ballot under another voter ID fails the ZKP [verified in sim, test 4b]. Re-submitting the same ballot is caught by the signature and then the spent-voter check (server.py:85–87, 104–106). Copying the ciphertexts with fresh proofs needs the randomness `r`, which is infeasible. Residual risk: an outsider cannot replay, but the server alone decides acceptance, so "independence" is only as good as the server. |
| 4 | Malleability / re-randomization | **Defended (outsider); not applicable (voter)** | The signature covers ciphers and proof (crypto_utils.py:68–75), so third-party mauling fails Check 2. The voter can permute their own ciphertexts and bit proofs and still pass [verified in sim, test 4c]. Harmless here, but it shows the proofs don't bind position. |
| 5 | Small-subgroup / invalid-element | **Defended for ciphertexts; unchecked for `h` and voter `pk`** | `is_group_element` uses `pow(x,Q,P)==1` (crypto_utils.py:33–36), applied at server.py:95. Scalars are range-checked (crypto_utils.py:39–40, 62, 132, 155). Not checked: params `h` (server.py:17) and registry `pk` values. These come from trusted setup, so this is low risk. Note `1` is accepted as a group element, which matters for row 9. |
| 6 | Weak group size (1024-bit, well-known prime) | **Vulnerable (to nation-state class adversary)** | crypto_utils.py:5–15. Logjam (Adrian et al., CCS 2015) argues 1024-bit DH groups are plausibly within nation-state reach. Precomputation for one well-known 1024-bit prime (Oakley Group 2) would enable passive decryption of 66% of VPN and 26% of SSH servers. A discrete log of `h` yields `x`, which decrypts every ballot. A discrete log of a voter `pk` enables vote forgery. Recommendation from weakdh.org: at least 2048-bit (e.g. RFC 3526 group 14) or an elliptic curve. — [weakdh.org](https://weakdh.org/); [CCS slides](https://weakdh.org/weakdh-ccs-slides.pdf); [Cisco](https://blogs.cisco.com/security/understanding-logjam-and-future-proofing-your-infrastructure) |
| 7 | Nonce reuse / bad nonce (Schnorr, ElGamal, CDS) | **Defended in code; no guard** | All nonces come from `secrets` (crypto_utils.py:29–30, 51, 82, 114–115, 121, 146). Nothing detects reuse, for example in a VM-snapshot restore or a patched RNG. Schnorr nonce reuse yields `sk = (s2−s1)/(e1−e2) mod Q` [verified in sim, test 6]. This is the same class as Sony's PS3 ECDSA failure (fail0verflow, 27C3, Dec 2010). — [Wikipedia PS3 homebrew](https://en.wikipedia.org/wiki/PlayStation_3_homebrew); [Schneier](https://www.schneier.com/?p=4555). ElGamal randomness reuse across two ballots `(g^r, g^m1 h^r)`, `(g^r, g^m2 h^r)` gives `b1/b2 = g^(m1−m2)`, which leaks the vote difference. No hedged or deterministic nonces (RFC 6979-style) are used. |
| 8 | Single trustee | **Vulnerable** | One `x` (setup_election.py:11–12) is printed to the console (setup_election.py:40) and typed into trustee.py:8. Whoever holds `x` plus any captured individual ballot learns that vote. The eavesdropper proxy (attacks/attack1_eavesdrop.py) captures ballots in full. The trustee also decrypts **any** file named tally.json with no proof it is the aggregate (trustee.py:10–19), so a malicious server can use the trustee as a decryption oracle on a single voter's ballot [verified in sim, test 7]. There is no decryption proof, so the trustee can announce any result. |
| 9 | Coercion / receipts / vote-selling | **Vulnerable** | (i) Randomness as receipt: `elgamal_encrypt` returns `r` (crypto_utils.py:85). `generate_vote_proof` discards it (crypto_utils.py:174–191), but a voter can trivially keep it, and the coercer checks `(g^r, g^m h^r)` [verified in sim, test 3]. (ii) **Transparent ballots:** the server accepts `c1 = 1`, i.e. `r = 0`, with a valid proof, so the vote is readable by anyone sniffing (`c2 = g^m`) [verified in sim, test 2]. A coercer can likewise dictate `r = H(seed)`. (iii) Covert channel: extra keys in the `proof` dict (e.g. `"receipt": ...`) are signed and accepted (crypto_utils.py:199; server.py:63) [verified in sim, test 4]. (iv) Credential selling: whoever holds `keys/voter_i.json` (voter.py:7–9) votes, and first-vote-wins (server.py:104–107), with no fake credentials and no re-voting. (v) Forced abstention: the voter ID crosses the wire in cleartext (voter.py:29–40) and is printed at server.py:78/113, so an observer of the network or logs sees who voted. |
| 10 | Italian / pattern attack | **Mostly not applicable** | One race and a one-hot ballot (crypto_utils.py:172–173). There is no published ballot list to search, but extra proof-dict fields (row 9 iii) would recreate a pattern channel if a bulletin board were added. |
| 11 | Malicious voting client | **Vulnerable** | voter.py encrypts the choice and signs (voter.py:22–26), then prints the *local* candidate name and the server reply (voter.py:44). There is no cast-or-audit challenge, no return codes and no board to check, so a trojaned voter.py or crypto_utils can encrypt any candidate undetectably. It also holds `sk`, so it can vote at any time. |
| 12 | Clash attack | **Vulnerable (trivially, because nothing is verifiable)** | There are no receipts or board at all, so the server, or a MITM forging the unauthenticated `ACCEPTED` (server.py:114), can drop ballots while voters believe they were counted. |
| 13 | Missing bulletin board / universal verifiability | **Vulnerable** | Individual ballots are not stored or published (server.py:25–26, 108–111). The server can omit, add (it has no voter keys, so it cannot add signed ballots, but nobody can check it didn't drop any) or swap `tally.json`. The trustee publishes no proof. There is no individual or universal verifiability, so the system is not E2E-verifiable as written. |
| 14 | Side channels | **Partially defended / accepted risk** | Python `pow` on big ints is not constant-time (exponents `x`, `sk`, `r`, `k`), but exploiting that over localhost TCP is impractical for a class demo. Distinct rejection strings act as an oracle (server.py:82, 87, 92, 96, 100, 106): Check 1 reveals registry membership (public anyway), and Check 6 reveals "already voted", but only to a holder of a valid signing key. There is a per-recv 10 s timeout (server.py:72) but no overall deadline, and one thread per connection (server.py:136–137), so slowloris-style DoS is possible. Ballots are capped at 1 MB (server.py:11, 37–38). |
| 15 | Metadata / traffic analysis | **Vulnerable** | Plain TCP. JSON carries `voter_id` in clear (voter.py:29–40). Connection timing links a voter to a moment, and attack1 already shows interception. With only the aggregate stored, the server itself could still log per-ballot aggregates and diff them (see row 16). |
| 16 | Small-electorate tally leakage | **Vulnerable (inherent)** | 5 voters, 3 candidates (setup_election.py:19, 32). The trustee prints exact counts (trustee.py:29). Unanimity reveals all votes. Also, `tally.json` can be written after any number of ballots (server.py:138–145), and the aggregate after k ballots divided by the aggregate after k−1 equals ballot k, which can then be sent to the trustee. |
| 17 | Persistence / reset | **Vulnerable** | `spent_voters` and the tally live only in memory (server.py:25–26). A restart wipes both, allowing re-voting and losing ballots. |

### Inferences
- The most "on-topic" privacy findings for the user's report are rows 8, 9 and 16. They show that the design's privacy rests on a single trustee and on the server's honesty, and it has no receipt-freeness.
- The transparent-ballot finding (row 9 ii) is notable because it slips past every existing check. An easy hardening is to reject `c1 == 1`. That does not achieve receipt-freeness, because any coercer-chosen `r` still works. Real receipt-freeness needs re-encryption by a server or token holder with a designated-verifier proof (Hirt–Sako style), or JCJ-style credentials.

### Gaps
- I did not run the live server. All "verified in sim" results call the copied `crypto_utils` functions directly, mirroring the server's check sequence.

---

## Q6. Which new attack-demo scripts would be realistic for a class project?

### Takeaway
Ten small scripts, each under about 80 lines, would cover the gap between the four existing attacks and the full landscape. Three succeed against the unmodified system and show real weaknesses: receipts and transparent ballots, the trustee decryption oracle, and the network MITM with a fake "ACCEPTED". The others run against deliberately weakened variants (`crypto_utils_weak.py`, kept separate) to show why each check exists. All math in proposals 1–6 was executed successfully in the scratch simulation.

### Cited Findings
(Each proposal's background is cited in Q1–Q5. The mechanics below are my own design, checked by simulation.)

1. **attack5_weak_fiat_shamir.py: forged sum proof when commitments are not hashed**
   - **Goal:** show why FS must hash commitments and statement (BPW 2012 — [ePrint 2016/771](https://eprint.iacr.org/2016/771); SwissPost — [Haines et al. 2020](https://openprivacy.ca/research/HowNotToProveYourElectionOutcome-IEEESP2020/)).
   - **Steps:**
     1. Copy the verifier into `variants/weak_fs.py`, where `_verify_sum_proof` checks `c == H("sum", ctx, A, B)` without `t1, t2`.
     2. voter_3 encrypts `[1,1,1]` with honest bit proofs (each entry really is 0/1).
     3. Set `c = H("sum", ctx, A, B)` with `z` random.
     4. Sign and send to a server instance importing the variant, then to the real server.
   - **Expected:** the variant accepts 3 votes; the real server rejects at Check 5 (crypto_utils.py:161) [verified in sim].
   - **Optional second half:** a variant that drops `ctx` from the hash. Copy voter_1's sniffed ciphers and proof into voter_2's ballot, re-sign with voter_2's key, and it is accepted (the Cortier–Smyth ballot-copying precondition). The real server rejects it [verified in sim, test 4b].
2. **attack6_schnorr_nonce_reuse.py**
   - **Goal:** recover a voter's signing key from two signatures that share `k` (PS3-class bug).
   - **Steps:**
     1. Use a variant signer with fixed `k`, e.g. `k = hash(sk)`, a "deterministic" signer done wrong without the message.
     2. Sign two ballots.
     3. Compute `sk = (s2−s1)·(e1−e2)^{-1} mod Q` and forge a third ballot as that voter.
   - **Which check catches it:** none on the server. Check 2 passes because the signature is genuine, so only the RNG discipline at crypto_utils.py:51 protects you [verified in sim].
   - **Extension:** ElGamal `r` reuse across two ballots leaks `g^(m1−m2)`.
3. **attack7_vote_selling_receipt.py (runs against the unmodified server)**
   - **Goal:** demonstrate no receipt-freeness.
   - **Steps:**
     1. The buyer sends the seller a seed; the seller builds the ballot with `r_i = H(seed, i)`, calling `elgamal_encrypt(pk, m, r)` and `_bit_proof(..., r, ...)` directly.
     2. The buyer runs the attack1 proxy, or the seller just forwards the JSON.
     3. The buyer checks `c == (g^r, g^m h^r)` for the claimed `m` and sees `ACCEPTED`.
     4. Variant: `r = 0` makes `c1 = 1`, so anyone sniffing reads the vote without any secret.
   - **Why it succeeds:** all six checks pass. Receipt-freeness is not a property the design attempts. Mitigations to discuss: reject `c1 == 1` (it only stops the transparent variant), server-side re-randomization plus a designated-verifier proof, or JCJ fake credentials [verified in sim, tests 2–3].
4. **attack8_trustee_decryption_oracle.py (unmodified trustee)**
   - **Goal:** show that a single trustee with no proof or aggregation check is a privacy single point of failure.
   - **Steps:**
     1. A "malicious server" (or a sniffer of attack1 traffic) writes `tally.json` containing only voter_1's three ciphertexts.
     2. The trustee runs trustee.py and prints, for example, `Alice 0, Bob 0, Carol 1`, which is voter_1's vote.
     3. Variant: put voter_1's slot-0, voter_2's slot-0 and voter_3's slot-0 ciphertexts in the three "candidate" rows, revealing three people's Alice-bits in one decryption.
   - **Which check should catch it:** none exists. Fixes: threshold decryption (k-of-n Pedersen DKG), a published board so anyone can recompute the aggregate, and Chaum-Pedersen decryption proofs [verified in sim, test 7].
5. **attack9_small_electorate_leak.py**
   - **Goal:** result-function leakage (BPRIV "strong consistency" scope).
   - **Steps:**
     1. Script all 5 voters for Alice, then decrypt: everyone's vote is revealed.
     2. Have 4 colluding voters vote Alice; the 5th voter's vote equals the tally minus 4.
     3. Stop the server after 1 ballot, i.e. Ctrl+C writes the aggregate of 1 (server.py:138–145).
   - **Why it succeeds:** inherent to exact-count tallies with n=5. Discuss minimum-electorate policies and not publishing per-candidate counts below a threshold.
6. **attack10_mitm_drop_and_fake_ack.py (unmodified system)**
   - **Goal:** clash / ballot-suppression without a bulletin board.
   - **Steps:**
     1. Modify attack1's proxy to read the voter's ballot.
     2. If it decrypts nothing but sees `voter_id` in clear and wants to suppress that voter (or detect abstention), return `b"ACCEPTED"` to the client and never forward.
   - **Why it succeeds:** no TLS (server.py:127–129) and an unsigned acknowledgement (server.py:114); the voter has no board to check. Fix: TLS plus a server-signed receipt containing the ballot hash, published on an append-only board.
   - This also demonstrates **forced-abstention detection** and **metadata** leakage, since `voter_id` is plaintext.
7. **attack11_malicious_client.py**
   - **Goal:** malicious voting client.
   - **Steps:** a trojaned `voter.py` encrypts candidate `(choice+1) % 3` but prints the user's choice. The server accepts.
   - **Then demo the Benaloh fix:** add an `--audit` mode in which the client commits to a ballot, then the user chooses "audit" (the client reveals `r`, the user verifies via an independent script and the ballot is discarded) or "cast". The trojan is caught with probability equal to the audit rate. Discuss the Culnane–Teague result that voters must randomize ([arXiv 2307.03258](https://arxiv.org/pdf/2307.03258)).
8. **attack12_weak_group_bsgs.py (variant parameters)**
   - **Goal:** make the "1024-bit is weak" point concrete at toy scale.
   - **Steps:**
     1. Generate a ~40–48-bit safe prime.
     2. Run setup with it, then use baby-step giant-step (~2^24 work) to recover `x` from `h`.
     3. Decrypt every captured ballot.
   - **Accompanying write-up:** Logjam's precomputation economics for 1024-bit Oakley Group 2 ([weakdh.org](https://weakdh.org/)). The real system is not breakable in class, but the attack's shape is identical.
   - **Optional:** a toy non-safe prime with smooth `p−1`, to show Pohlig–Hellman and why the subgroup check plus safe prime matter.
9. **attack13_unbound_public_key.py (advanced, optional)**
   - **Goal:** probe the omission of `h` from the FS hash.
   - **Steps:** in a variant where setup lets an attacker substitute `h` *after* a ballot's proof was generated (e.g. trustee "rotates" keys), check whether old proofs still verify, and whether a malicious setup can pick `h` to make a non-0/1 ciphertext verify.
   - **Expected result:** honest proofs fail under a new `h`, because the verifier recomputes `B_j` with `h`. A full forgery needs solving the BPW-style equations, which I did not complete.
   - **Deliverable:** a write-up explaining why strong FS hashes `(P, G, h)`, plus the one-line fix of adding `h` to `hash_to_int` calls. Mark as stretch.
10. **attack14_slowloris_dos.py**
    - **Goal:** availability.
    - **Steps:** open N connections, each sending 1 byte every 9 s.
    - **Why it succeeds:** the per-recv timeout of 10 s (server.py:72) has no overall deadline, and there is one thread per connection (server.py:137), so threads pile up. Fix: an absolute deadline and a bounded thread pool.

### Inferences
- **Priority for a class project (realism vs. effort):** 3 (receipts/transparent ballot), 4 (trustee oracle), 10 (MITM fake-ACK), 1 (weak FS), 2 (nonce reuse), 5 (small electorate). These are each roughly an hour, and three of them break the *unmodified* system, which makes for a stronger presentation than variant-only demos.
- **Cheap hardening to pair with the demos:**
  - add `P, G, h` to every FS hash;
  - reject `c1 == 1`;
  - reject unknown keys in `proof`;
  - make the trustee refuse `m > 10` instead of printing 11;
  - TLS plus a signed receipt;
  - persist `spent_voters`;
  - move to a 2048-bit (RFC 3526 group 14) or EC group;
  - threshold trustees with decryption proofs;
  - a public bulletin board.

### Gaps
- Proposal 9's full forgery construction is unverified (see Q3 gap).
- No timing measurements were taken for side-channel claims, which are qualitative.
- I found no authoritative source giving a current (2026) cost estimate for a 1024-bit DLP precomputation; the Logjam 2015 figures are the latest I cite.
