# Cryptographic attacks on keys, group parameters, randomness and implementations of ElGamal-based e-voting systems

Scope note: ZKP / Fiat-Shamir / ballot-copying and coercion attacks are covered by other researchers and are excluded here. Research date 2026-12-08. About 20 tool calls; some items below come from recall and are marked as UNVERIFIED in Gaps.

## Q1. Moscow 2019 City Duma blockchain e-voting: Gaudry's 256-bit key break, the 1024-bit "fix" and the follow-up leak

### Takeaway
This is the clearest real-world break of ElGamal parameters in an election. Moscow's 2019 system chained three ElGamal layers, each under a safe prime below 256 bits (sized to fit Solidity's uint256). Gaudry recovered all three private keys in minutes with CADO-NFS on a PC. The "fixed" 1024-bit single-ElGamal version encrypted raw candidate IDs that were not mapped into the quadratic-residue subgroup. As a result, each ciphertext's Legendre symbol leaked one bit of the vote, which was enough to tell apart a 2-way race (Golovnev). Both flaws were found during the public test phase (July to August 2019), before the 8 Sep 2019 election, and both were patched. Property broken: ballot privacy (and, for attack 1, any confidentiality of intermediate results).

### Cited Findings
- Paper: P. Gaudry (CNRS/Inria/Univ. Lorraine) and A. Golovnev (Harvard), "Breaking the Encryption Scheme of the Moscow Internet Voting System". arXiv Aug 2019, revised Nov 2019 as a merger of two notes; published at Financial Cryptography 2020. — [arXiv 1908.05127](https://arxiv.org/abs/1908.05127v2); companion note by Golovnev: [arXiv 1908.09170](https://arxiv.org/pdf/1908.09170); [HAL](https://hal-univ-tlse3.archives-ouvertes.fr/INRIA/hal-02266264)
- Original scheme (repo revision d70986b2c4da): three nested ElGamal encryptions, each over F_p* with a safe prime modulus, all smaller than 256 bits. The code checked sizes against SOLIDITY_MAX_INT = 2^256 − 1. — [ar5iv full text](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Key recovery: CADO-NFS recovered the three keys on a 4-core, 16 GB PC in 425 s, 507 s and 314 s (160 s wall-clock for key 1 on a 64-core server). Generic tools did much worse: Sage/Pari ran 4 days without finishing, and Magma took about 24 h on 64 cores with 130 GB RAM. The keys used were dated 18 Aug 2019. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- CNRS press release: Gaudry obtained a private key "in about 20 minutes" on a standard computer using free software. — [CNRS](https://www.cnrs.fr/en/online-voting-test-moscow-security-flaw-discovered-cnrs-researcher); [Gaudry blog](https://members.loria.fr/PGaudry/?p=400)
- Timeline: source code published 17 Jul 2019 with a public challenge and a bounty of up to 2M rubles (about $30k). Final public test 28 Aug 2019. Repository updated 6 Sep 2019. Election 8 Sep 2019. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Modified version (rev 1d4f348681e9): 1024-bit key, single ElGamal layer. The generator was changed to a quadratic residue (QR), but messages were not mapped into the QR subgroup. So the Legendre symbol of the ciphertext component b = m·h^r equals the Legendre symbol of m, a one-bit leak per ballot (in published test data, 5 of 10 components were QRs). In the 28 Aug test the two deputy IDs were one QR and one QNR, so the paper says the leak "would have decoded all votes". In real districts, if the top two candidates' IDs fall on opposite sides of the split, each ballot is revealed unless it is for a minor candidate. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127); [Golovnev note](https://arxiv.org/pdf/1908.09170)
- What was encrypted: a bare 32-bit "deputy id" with no padding or nonce, and the ID-to-candidate mapping was public. That makes the small message space trivially searchable once any structural leak exists. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Final version (rev 51aa4300aceb): messages are squared before encryption (forcing them into the QR subgroup), p ≡ 3 mod 4, and decryption takes a square root. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- The developers were initially skeptical and denied that the second attack was a threat. Decryption was moved off-chain because there was "not enough time" to build a multiprecision library in Solidity. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Election day: more than 10,000 online voters across 3 districts, and one district was decided by fewer than 100 votes. The private key was posted to the blockchain after the election, and Meduza used it to decrypt 9,810 ballots. Blockchain access was cut a few hours later. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Authors' residual concerns: 1024-bit keys are "too small for medium-term security". Textbook ElGamal is not IND-CCA2. The prime was generated non-publicly, so a trapdoored (SNFS-friendly) prime cannot be ruled out. The paper calls for a clear specification, homomorphic tally or verifiable mixnets. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Press noted that the claims concerned the encryption layer, not the blockchain platform. — [Yahoo/CoinDesk coverage](https://news.yahoo.com/moscow-blockchain-voting-system-completely-121718968.html)

### Inferences
- Both attacks were demonstrated against live public-test infrastructure and fixed before the election, so they are "exploited in a test, not in a real election". Post-election ballot decryption was by design, since the key was published.
- Root causes: parameter sizes driven by platform constraints (the EVM word size), and the absence of encoding messages into the prime-order subgroup. Defense: use groups of at least 2048 to 3072 bits (or a 256-bit elliptic curve), a prime-order subgroup with messages encoded into it (or exponential ElGamal with g^m), and verifiably generated parameters (nothing-up-my-sleeve).

### Gaps
- I did not verify the exact bit length of each of the three original primes beyond "< 256 bits", or whether the 1024-bit prime was ever shown to be trapdoored. No source found.

## Q2. Estonia: ROCA (CVE-2017-15361), Springall et al. (CCS 2014), and IVXV issues 2019–2026

### Takeaway
Estonian i-voting depends on national ID-card RSA keys for authentication and ballot signatures. ROCA showed that about 750k to 760k cards issued from 17 Oct 2014 had RSA keys factorable from the public key alone, at roughly $40k worst-case per 2048-bit key in 2017. That cost is a targeted vote-forgery and impersonation risk, not a mass one. Estonia revoked or updated the certificates in Nov 2017, and no exploitation in an election was reported. Springall et al. (2014) showed practical client and server malware attacks plus lax operational security. Later academic work (2021–2023) found privacy and individual-verifiability flaws in IVXV, which the designers confirmed.

### Cited Findings
- ROCA paper: Nemec, Sýs, Švenda, Klinec, Matyáš, "The Return of Coppersmith's Attack: Practical Factorization of Widely Used RSA Moduli", ACM CCS 2017. Infineon RSALib generated primes of a special structure (p = k·M + (65537^a mod M)), enabling a Coppersmith-based factorization. — [CRoCS page](https://crocs.fi.muni.cz/public/papers/rsa_ccs17); [roca.crocs.fi.muni.cz](https://roca.crocs.fi.muni.cz)
- Worst-case cost (2017): $76 for 1024-bit and about $40k for 2048-bit on AWS c4. The 2048-bit case took 140.8 CPU-years on an E5-2650 v3; expected time is half the worst case. CERT-EU estimated at most 17 days and $40,300 on 1,000 AWS instances. A later improvement cut costs by more than 10x for some keys (Bernstein-Lange). — [CRoCS](https://crocs.fi.muni.cz/public/papers/rsa_ccs17); [CERT-EU advisory 2017-023](https://www.cert.europa.eu/publications/security-advisories/2017-023/); [Bernstein & Lange blog](https://blog.cr.yp.to/20171105-infineon.html)
- Estonia: the Information System Authority (RIA) was notified in late August 2017 and announced on 5 Sep 2017 that about 750,000 cards issued after 17 Oct 2014 were potentially affected. Certificates of about 760k cards were later suspended until holders updated them, and holders needed renewal to use "i-voting". — [RIA](https://ria.ee/en/news/possible-security-vulnerability-detected-estonian-id-card-chip); [RIA renewal](https://ria.ee/en/news/id-cards-affected-security-risk-can-be-renewed-november); [SC Magazine](https://scmagazine.com/news/estonia-suspends-national-760000-id-cards-found-prone-to-encryption-vulnerability); [EDRi](https://edri.org/our-work/estonian-eid-cryptography-mess-750000-cards-compromised/); [Schneier](https://www.schneier.com/blog/archives/2017/09/security_flaw_i.html)
- Card counts differ across sources: about 750k initially, 760k at the block, and about 800k in a later government summary. — [Wikipedia: Estonian ID card](https://www.wikipedia.org/wiki/Estonian_ID_card)
- Springall, Finkenauer, Durumeric, Kitcat, Hursti, MacAlpine, Halderman, "Security Analysis of the Estonian Internet Voting System", ACM CCS 2014. Observed 2013 municipal and 2014 EP elections. Demonstrated (on a replica) counting-server malware that changes votes between decryption and tabulation, and client-side malware that silently steals votes. Documented lax opsec: software downloaded over insecure connections, and root passwords typed in view of cameras. Recommended halting i-voting. — [estoniaevoting.org paper](https://estoniaevoting.org/findings/paper/); [PDF (VerifiedVoting mirror)](https://verifiedvoting.org/wp-content/uploads/2020/07/Estonia_2014_IVotingReport.pdf); [summary](https://estoniaevoting.org/findings/summary/)
- IVXV vote privacy: J. Müller showed attacks on IVXV vote privacy that exploit the homomorphic (malleable) property of its ElGamal encryption under the system's own threat model, and proposed fixes. — [ORBilu PDF](https://orbilu.uni.lu/bitstream/10993/49442/1/main.pdf); [ePrint 2021/1098](https://eprint.iacr.org/2021/1098)
- Verification app: a 2021 work showed that the verification app sees the plaintext vote, so a malicious verifier app can leak it. A separate attack exploits revoting and needs only a compromised voting client. — [arXiv 2109.01994](https://arxiv.org/pdf/2109.01994)
- FC 2023 Voting workshop (SHR23): a previously unknown flaw undermining IVXV's individual verifiability. The authors expected it to be patched in the next IVXV version. — [FC23 paper](https://fc23.ifca.ai/voting/papers/SHR23.pdf); [Springer DOI](https://doi.org/10.1007/978-3-031-32415-4_21)

### Inferences
- ROCA broke authenticity and integrity (the ability to sign a ballot as another voter) rather than ElGamal secrecy. Because revoting is allowed (the last vote counts), a forged signature could have overwritten a victim's vote. The cost per key made this targeted-only in 2017.
- Lesson for key and parameter attacks: an i-voting system inherits the key-generation quality of its eID hardware. Defenses: key-generation audits, certificate revocation capability, and fingerprint tests for keys (the ROCA detection tool).

### Gaps
- I did not confirm the current IVXV ElGamal group (MODP vs elliptic curve) or any 2024–2026 IVXV cryptographic advisory. The searches found none.
- No public evidence of ROCA being exploited against Estonian voters.

## Q3. Strength of 1024-bit safe-prime MODP groups (e.g., RFC 2409 Oakley Group 2) today; Logjam precomputation; DL records; guidance

### Takeaway
1024-bit prime-field discrete log is below every current national minimum (2048 bits or more for NIST and ANSSI through 2030; 3000 bits or more for BSI and the EU ECCG). The academic DL record is 795 bits (Dec 2019, about 3,100 core-years). Breaking 1024 bits was estimated in 2015 to be within nation-state reach, especially because NFS precomputation depends only on the prime. A widely shared standard 1024-bit prime, such as Oakley Group 2, is therefore a specific, amortizable risk: one precomputation lets the attacker compute every key and ballot under that group, retroactively. For long-lived ballot secrecy, 1024-bit is unacceptable.

### Cited Findings
- Adrian, Bhargavan, Durumeric, Gaudry, Green, Halderman, Heninger, Springall, Thomé, Valenta, VanderSloot, Wustrow, Zanella-Béguelin, Zimmermann, "Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice", ACM CCS 2015 (CACM 2019). NFS precomputation depends only on p. After a one-week precomputation for a 512-bit group, individual logs took about a minute (Logjam). They estimated 768-bit groups within academic reach and 1024-bit within nation-state reach. Precomputing one popular 1024-bit prime would allow passive decryption of about 18% of top-million HTTPS sites. Snowden documents are consistent with NSA exploiting 1024-bit DH for VPNs (an inference, not confirmed). Recommended moving to 2048-bit or larger and avoiding shared fixed primes. — [paper PDF](https://weakdh.org/imperfect-forward-secrecy.pdf?cve=title); [Microsoft Research](https://www.microsoft.com/en-us/research/publication/imperfect-forward-secrecy-how-diffie-hellman-fails-in-practice/); [CACM 2019](https://cacm.acm.org/magazines/2019/1/233523-imperfect-forward-secrecy/abstract); [Bhargavan slides](https://www.lix.polytechnique.fr/~guillevic/catrel-workshop/Karthik_Bhargavan_CATRELworkshop.pdf)
- Ronen and Shamir published a critique of the practical implications ("Critical Review of Imperfect Forward Secrecy"). — [Wikipedia: Logjam](https://en.wikipedia.org/wiki/Logjam_(computer_security))
- DL record: on 2 Dec 2019, Boudot, Gaudry, Guillevic, Heninger, Thomé and Zimmermann computed a discrete log modulo a 795-bit (240-digit) safe prime (RSA-240 + 49204) using CADO-NFS, at about 3,100 core-years (Xeon Gold 6130 reference). They concluded DL is "not much harder" than factoring of the same size. A conflicting Wikipedia revision lists "3132 core hours", likely a units error. — [ePrint 2020/697 (CRYPTO 2020)](https://eprint.iacr.org/2020/697); [arXiv 2006.06197](https://arxiv.org/pdf/2006.06197); [Wikipedia: DL records](https://en.wikipedia.org/wiki/Discrete_logarithm_records); [UCSD press](https://today.ucsd.edu/story/RSAkeysrecord2019)
- Gaudry and Golovnev on Moscow: 1024-bit is "too small for medium-term security", and a non-public prime generation leaves trapdoor (SNFS) risk. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Current minimum DL field sizes per keylength.com (page footer dated 8 Dec 2026):
  - ANSSI: 2048 bits through 2030 (PG-083 v3.00, 03/2026).
  - BSI: 3000 bits through 2032 (TR-02102-1 v2026-01).
  - NIST: 2048 bits through 2030 (SP 800-57 Pt1 Rev6 IPD, 12/2025).
  - EU ECCG ACM v3.0: 3000 bits through 2033.
  - NSA CNSA 1.0 (legacy): 3072 bits.
  - CNSA 2.0: no classical DL; quantum-resistant algorithms are required.
  — [keylength.com compare](https://www.keylength.com/en/compare/)
- BSI TR-02102-1 v2026-01 sets the first fixed end dates for classical mechanisms. After those dates, BSI expects classical algorithms to be used only in hybrid combination with PQC. — [BSI TR-02102](https://bsi.bund.de/dok/TR-02102-en); [postquantum.com summary](https://postquantum.com/security-pqc/bsi-tr-02102-cryptographic-guideline-update/)
- Reference systems: ElectionGuard 2.x uses exponential ElGamal with a 4096-bit p, q = 2^256 − 189, and p built from the binary expansion of a mathematical constant (ln 2 in v2.0, replacing Euler–Mascheroni γ). The high and low 256 bits are all ones, and (p−1)/(2q) is prime. — [ElectionGuard baseline parameters](https://deploy-preview-301--condescending-wing-076a38.netlify.app/spec/web/4_Baseline_Parameters); [ElectionGuard releases](https://www.github.com/Election-Tech-Initiative/electionguard/releases); [electionguard.vote/spec](https://electionguard.vote/spec/)
- Swiss Post uses verifiably generated 2047–2048-bit (and larger) parameters. Haines, Pereira and Teague (2023) noted non-uniform prime selection (some q values are about 80x more likely), and a bounty finding showed the parameter-generation seed was underspecified (YWH-PGM2323-192). — [HPT 2023 report](https://www.bk.admin.ch/dam/bk/en/dokumente/pore/E_Voting/Examination_reports_August2023/Scopes%201%20and%202%20Final%20Report%20Thomas%20Haines,%20Olivier%20Pereira,%20Vanessa%20Teague%2031.07.2023.pdf.download.pdf/Scopes%201%20and%202%20Final%20Report%20Thomas%20Haines,%20Olivier%20Pereira,%20Vanessa%20Teague%2031.07.2023.pdf); [Swiss Post bug-bounty issue 58](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/58); [reversemode blog](https://www.reversemode.com/2024/01/finding-vulnerabilities-in-swiss-posts.html)

### Inferences
- Is a widely shared standard 1024-bit prime a specific risk? Yes. (a) The NFS precomputation (sieve plus linear algebra) is per-prime and reusable. After it, each individual log (an election key, or any trustee share's public key) costs minutes to hours. (b) Oakley Group 2 is a high-value target already used by VPNs, so a nation-state that has precomputed it gets voting keys "for free". (c) Ballots are archived publicly on bulletin boards, so a break years later still violates privacy (retroactive). By contrast, a fresh random 1024-bit prime forces a full per-election computation. That raises the cost but still falls short of every guideline.
- On trapdoor risk: Oakley primes are derived from π (nothing-up-my-sleeve), so an SNFS trapdoor is not a concern for them. The concern is that they are public and shared. Custom primes should be verifiably generated (as in ElectionGuard and Swiss Post) to rule out SNFS trapdoors of the kind Fried-Gaudry-Heninger-Thomé demonstrated (I did not fetch a source for that paper; see Gaps).
- Recommended defense: at least a 3072-bit prime-order subgroup (BSI and ECCG want 3000 now), or P-256 / Curve25519 / Ristretto255 (an approximately 128-bit level), with plans for PQ or everlasting privacy.

### Gaps
- UNVERIFIED (from memory, not fetched): the IFS paper's figure that about 66% of IKE VPN servers supported Oakley Group 2. Fried et al., "A kilobit hidden SNFS discrete logarithm computation" (Eurocrypt 2017), which demonstrated a trapdoored 1024-bit prime. Neither was checked in this session.
- I found no public report of an actual 1024-bit prime-field DL computation as of Dec 2026.

## Q4. Small-subgroup / invalid-element attacks; group-membership checks; exponential ElGamal tally limits

### Takeaway
The real-world instance of non-membership leakage is Moscow 2019 (messages outside the QR subgroup leaked their Legendre symbol). In general, failing to check that public keys, ciphertext components and proof commitments lie in the order-q subgroup enables small-subgroup confinement and leakage, and can undermine the soundness of the Schnorr and Chaum-Pedersen proofs that verifiers rely on. Exponential ElGamal (g^m) makes encoding safe and homomorphic. Its cost is that the tally requires a small discrete log, so it is feasible only for bounded totals (baby-step giant-step, about √N).

### Cited Findings
- Moscow modified scheme: m was not mapped into the QR subgroup ⇒ one bit per ballot leaked via the Legendre symbol. Fix: square the message, p ≡ 3 mod 4. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127); [Golovnev](https://arxiv.org/pdf/1908.09170)
- A subgroup confinement attack forces a value into a small subgroup. Checking only K ≠ 1 is insufficient; full subgroup-membership validation (y^q ≡ 1 mod p, 1 < y < p) is required. — [Wikipedia: Small subgroup confinement attack](https://en.wikipedia.org/wiki/Small_subgroup_confinement_attack); [USPTO patent 8464060 text](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/8464060)
- ElectionGuard defines exponential ElGamal in the order-q subgroup of Z_p*, with fixed (p, q, g), and parameterizes its Schnorr and Chaum-Pedersen proofs by them. Its p is chosen so that (p−1)/(2q) is prime, which limits small subgroups to orders 2, q and the large cofactor. — [ElectionGuard components](https://deploy-preview-308--condescending-wing-076a38.netlify.app/spec/web/3_electionguard_components); [baseline parameters](https://deploy-preview-301--condescending-wing-076a38.netlify.app/spec/web/4_Baseline_Parameters); [Benaloh et al., USENIX Security 2024](https://usenix.org/system/files/usenixsecurity24-benaloh.pdf); [ePrint 2024/955](https://eprint.iacr.org/2024/955.pdf)

### Inferences
- Exponential ElGamal recovers the tally T by solving g^T = M for T ≤ N (voters × max weight). BSGS takes O(√N) time and memory, which is trivial for national-scale counts (N ≈ 10^7, √N ≈ 3,000). It is a limit only for large-integer or ranked-choice encodings packed into one ciphertext. It also means individual ballots must be bounded (range proofs), or a malicious g^1000 ballot inflates the count. Range proofs are the ZKP topic, out of scope here.
- Defenses: validate every received group element (keys, ciphertexts, proof commitments) for subgroup membership. Use safe primes or primes with a large prime cofactor. Encode messages into the subgroup. On elliptic curves, use prime-order groups (Ristretto) or explicit cofactor handling plus invalid-curve point checks.

### Gaps
- I found no published CVE or advisory for a missing membership check in Helios, Belenios or ElectionGuard specifically. (Historical Helios issues are ZKP and Fiat-Shamir problems, covered by another researcher.)

## Q5. Randomness failures: ElGamal nonce reuse, Schnorr/DSA nonce reuse or bias (lattice attacks), weak RNGs in voting clients

### Takeaway
In ElGamal, reusing r across two ciphertexts under the same key lets anyone compute m1/m2 = b1/b2. With small vote spaces this reveals equality, and given one known vote it reveals all the others. Short or low-entropy r reduces privacy to a brute-force search over r. In Schnorr and (EC)DSA signatures (used by voters, trustees and servers), a reused k reveals the key from two signatures. Biased or partially leaked k bits enable lattice / hidden-number-problem key recovery (Minerva 2020; LadderLeak 2020, with less than 1 bit of leakage). A real voting case: Swiss Post's system used a nonce with only 48 bits of entropy, found by Haines and fixed in hotfix 1.4.5.1 (2025).

### Cited Findings
- Swiss Post e-voting: Thomas Haines found a nonce derived from a 12-hex-character value giving only 48 bits of entropy. Swiss Post classed it "security-relevant" but "low risk". Hotfix 1.4.5.1 moved to 96-bit nonces (the recommended minimum). Aleksander Essex's examination report (30 May 2025) found the fix adequate. — [Essex report 30.05.2025 (Federal Chancellery)](https://www.bk.admin.ch/dam/bk/en/dokumente/pore/E_Voting/Examination-reports-June-2025/Scopes%201%20and%202%20Final%20Report%20Aleksander%20Essex%2030.05.2025.pdf.download.pdf/Scopes%201%20and%202%20Final%20Report%20Aleksander%20Essex%2030.05.2025.pdf) (the direct fetch returned 404 in this session; details are from the search-index snippet); [infrastructure-1.4.5.1 tag](https://gitlab.com/swisspost-evoting/e-voting/evoting-e2e-dev/-/tags/infrastructure-1.4.5.1)
  - Caveat: it is not confirmed whether this "nonce" was an ElGamal randomizer or a symmetric/AEAD nonce. The 96-bit target suggests an AES-GCM-style nonce. The report-writer should treat it as "a randomness-length flaw in a production voting system", not as ElGamal r reuse.
- Moscow: the plaintext was a bare 32-bit deputy ID with no nonce or padding inside the message. This was not itself a randomness failure, but it shows how a tiny message space amplifies any leak. — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Minerva (Jančár, Sedláček, Švenda, Sýs, TCHES 2020): a timing leak of the nonce bit-length in ECDSA/EdDSA implementations (libgcrypt, wolfSSL, MatrixSSL, Crypto++, SunEC, Athena IDProtect smartcards) enables lattice key recovery on 256-bit curves. It needs about 500 signatures in simulation, 1,200 for real libraries and 2,100 for smartcards, and reduced the TPM-FAIL requirement from about 40,000 to 900 signatures. — [ePrint 2020/728](https://ia.cr/2020/728); [Minerva paper](https://minerva.crocs.fi.muni.cz/assets/Minerva.pdf); [CRoCS](https://crocs.fi.muni.cz/public/papers/minerva_tches20)
- LadderLeak (Aranha, Novaes, Takahashi, Tibouchi, Yarom, CCS 2020): cache-timing on the Montgomery ladder (OpenSSL 1.0.2u/1.1.0l, RELIC 0.4.0) leaks the nonce MSB with probability below 1. An improved Bleichenbacher Fourier HNP attack achieved full key recovery for OpenSSL ECDSA over sect163r1 and NIST P-192. — [RWC 2021 slides](https://iacr.org/submit/files/slides/2021/rwc/rwc2021/13/slides.pdf); ePrint 2020/615

### Inferences
- In ElGamal, reuse of r under the same public key h gives b1/b2 = m1/m2 (or g^{m1−m2} in exponential ElGamal). With k candidates, an observer learns whether two ballots are equal and, given any one known ballot, all the linked ones. If r is drawn from a small space (e.g., 48 bits), an attacker checks a1 = g^r for each candidate r, and then m = b1/h^r. Exponential cost 2^48 is feasible today for a funded attacker (my estimate, not sourced). Property broken: privacy.
- Defense: derive r with a CSPRNG of full log2(q) bits. Where determinism is required (ElectionGuard derives nonces from a seed via HMAC), use domain-separated KDFs that never repeat across ballots or selections. Use RFC 6979 / deterministic or hedged nonces for Schnorr/ECDSA signatures, plus constant-time scalar multiplication.
- Voting clients are typically JavaScript in browsers (Helios, Belenios, Swiss Post, Moscow) and rely on crypto.getRandomValues. Math.random-based fallbacks would be catastrophic. I found no documented real voting-client RNG failure in this session.

### Gaps
- UNVERIFIED and not fetched: classic non-voting nonce-reuse exploits (Sony PS3 ECDSA, 2010; Android SecureRandom Bitcoin wallets, 2013) and Debian OpenSSL weak keys (CVE-2008-0166). These are useful analogies but were not sourced here.
- No public incident found of ElGamal r-reuse in a deployed voting system.

## Q6. Single trustee / key compromise; threshold decryption; incidents of key mishandling

### Takeaway
A single election decryption key is a single point of failure for privacy (whoever holds it can decrypt individual ballots) and for availability (losing it makes the tally impossible). Moscow 2019 had a single key, published after the election, which let journalists decrypt every ballot. Modern designs split the key: Pedersen-style DKG in ElectionGuard (k-of-n guardians), Helios multi-trustee, Swiss Post's control components. The incidents documented in this session involve operational key-management failures rather than cryptanalytic ones.

### Cited Findings
- ElectionGuard: before each election, guardians generate key pairs and exchange shares of their private keys, so that a pre-set quorum k of n can decrypt even if some guardians are unavailable. v2.1 generates three distinct key sets and adds a guardian record that guardians verify. — [ElectionGuard components](https://deploy-preview-308--condescending-wing-076a38.netlify.app/spec/web/3_electionguard_components); [ElectionGuard releases](https://www.github.com/Election-Tech-Initiative/electionguard/releases); [Benaloh et al. USENIX Sec 2024](https://usenix.org/system/files/usenixsecurity24-benaloh.pdf)
- Moscow: the private key was posted on-chain after the election, and Meduza decrypted 9,810 ballots. Secrecy relied on trusting the server, and the paper says secrecy from the server "was not a goal". — [ar5iv](https://ar5iv.labs.arxiv.org/html/1908.05127)
- Estonia (Springall et al.): root passwords were typed in view of cameras, and critical software was downloaded over insecure connections. These opsec lapses threaten the key-holding counting server. — [estoniaevoting.org](https://estoniaevoting.org/findings/paper/)

### Inferences
- Threshold DKG (Pedersen 1991, Gennaro et al. 1999) means no single party ever holds the full key. Privacy needs k colluding guardians, and availability tolerates n − k losses. Verifiable partial decryptions (Chaum-Pedersen proofs) detect a cheating trustee. The residual risk is that a k-collusion, or a compromised key-ceremony machine, still breaks privacy. Hence air-gapped ceremonies and independent guardian software.

### Gaps
- I did not source Pedersen 1991 / Gennaro-Jarecki-Krawczyk-Rabin 1999 URLs in this session.
- I found no further documented real-world incidents of election private-key loss or leak beyond Moscow and Estonian opsec.

## Q7. Side channels / timing on modular exponentiation; Python big-int non-constant-time

### Takeaway
I found no voting-specific published side-channel attack. Generic results (Minerva, LadderLeak) show that tiny timing leaks of secret exponents and nonces suffice for key recovery. Voting implementations frequently use non-constant-time big-integer libraries: Python int/pow, gmpy2 (GMP's mpz_powm is not constant-time; mpz_powm_sec is), JavaScript BigInt, and Java BigInteger. That makes trustee decryption and voter-side encryption randomness plausible targets where an attacker can co-locate or time remotely.

### Cited Findings
- Minerva: bit-length-dependent timing of scalar multiplication leaks nonce bit-lengths, enough for full key recovery with hundreds to thousands of signatures, including on certified smartcards. — [ePrint 2020/728](https://ia.cr/2020/728)
- LadderLeak: cache timing leaks less than 1 bit of the nonce, still enough for key recovery. — [RWC slides](https://iacr.org/submit/files/slides/2021/rwc/rwc2021/13/slides.pdf)

### Inferences
- Exposure in voting: (1) Trustee or guardian decryption computes A^{s_i} with the long-term secret share. If a trustee service answers decryption requests (online decryption oracles, as in Moscow's planned smart-contract decryption), a timing channel on s_i is a key-recovery vector. (2) Voter clients compute g^r and h^r. Leaking r reveals the vote, and on shared or malware-infected devices a cache attack is plausible. (3) Signature keys in eID cards (Estonia) are exactly the Minerva-class smartcard scenario.
- Defenses: constant-time exponentiation (fixed-window Montgomery ladder, GMP mpz_powm_sec, libsodium or Ristretto for EC), exponent blinding (s + k·q), and offline air-gapped decryption ceremonies so no remote timing oracle exists.

### Gaps
- UNVERIFIED: Python's int and pow(), and the ElectionGuard Python reference (which uses gmpy2), are not documented as constant-time. No authoritative source was fetched, and I found no published timing attack against ElectionGuard, Helios or Belenios.

## Q8. Quantum threat / harvest-now-decrypt-later and everlasting privacy

### Takeaway
ElGamal (finite-field or EC) falls to Shor's algorithm. Because election bulletin boards publish ciphertexts permanently, any future cryptographically relevant quantum computer (or classical DL advance) can decrypt archived ballots retroactively: "harvest now, decrypt later" is built into public verifiability. Everlasting-privacy research (Moran-Naor; perfectly hiding commitments on the public board, with ciphertexts kept private) mitigates this. Its trade-off is that insiders who hold the private ciphertext box can still break privacy, and the ZK proofs themselves need post-quantum replacements.

### Cited Findings
- Everlasting privacy (term coined by Moran and Naor) protects against computationally unbounded future adversaries. "Practical everlasting privacy" restricts the future adversary to the public bulletin-board data. — [Springer 2024 chapter](https://link.springer.com/chapter/10.1007/978-3-031-72244-8_8); [Grontas, Pagourtzis, Zacharakis, ePrint 2019/1193](https://eprint.iacr.org/2019/1193)
- Pointcheval (ePrint 2024/742): publish perfectly hiding commitments and proofs while keeping ciphertexts private. Privacy becomes unconditional once results and proofs are public. — [ePrint 2024/742](https://eprint.iacr.org/2024/742)
- Limitation: commitment-based schemes cannot give strong everlasting privacy against insiders who access the secret ballot box. — [Truderung, arXiv 2511.10265 (Nov 2025)](https://arxiv.org/abs/2511.10265)
- Verifiability relies on ZK proofs that are themselves quantum-vulnerable, so efficient PQ primitives covering both privacy and verifiability remain open (2025 PhD dissertation, Univ. Luxembourg). — [Mosaheb dissertation](https://orbilu.uni.lu/bitstream/10993/65165/1/PhD-Dissertation_Rafieh-MOSAHEB.pdf)
- Policy: BSI TR-02102-1 v2026-01 sets end dates after which classical asymmetric algorithms are expected only in hybrid with PQC. NSA CNSA 2.0 (from 2027) gives no classical DL option. — [postquantum.com on BSI](https://postquantum.com/security-pqc/bsi-tr-02102-cryptographic-guideline-update/); [keylength.com](https://www.keylength.com/en/compare/)
- Related ePrint 2025/002 on everlasting / PQ voting appeared in results but was not read. — [ePrint 2025/002](https://eprint.iacr.org/2025/002.pdf)

### Inferences
- For an ElGamal voting system today, the practical stance is a large group (3072-bit or more, or an EC at 128-bit security) to resist classical attackers for decades. Quantum risk to archived ballots can only be addressed architecturally: limit publication of raw ciphertexts and publish perfectly hiding commitments, or move to lattice-based encryption and proofs. Property at stake: long-term ballot privacy. Integrity and verifiability of past elections are not retroactively affected by a later key break, though future forged proofs could muddy disputes.

### Gaps
- I did not catalog lattice-based PQ voting schemes (e.g., EPOQUE, Aranha et al. lattice-based voting). They were not fetched in this session.
- I found no deployed national e-voting system advertising everlasting privacy as of Dec 2026. The searches found none.
