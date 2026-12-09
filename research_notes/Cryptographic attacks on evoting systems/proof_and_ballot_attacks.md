# Cryptographic Attacks on ZK Proofs and Ballot-Validity Machinery in Homomorphic-ElGamal E2E-V Voting

Scope note: this covers attacks on proof systems (Fiat-Shamir, Chaum-Pedersen/CDS disjunctive proofs, shuffle proofs, decryption proofs), ballot handling (replay, malleability, weeding, clash), and the verification layer. It does not cover key sizes/parameters or coercion. Where a claim comes from the researcher's background knowledge and was NOT confirmed by a fetched source in this session, it is placed in Gaps or marked "(unverified in this session)".

Research limits: about 20 tool calls. The full PDF of Haines et al. (S&P 2020) was downloaded but could not be text-extracted, because no PDF tools were available. Some technical specifics of the Swiss Post flaws are therefore given at the level reported by press and abstracts, with the deeper details listed under Gaps.

---

## Q1. Weak vs strong Fiat-Shamir: Bernhard-Pereira-Warinschi, "How Not to Prove Yourself" (Asiacrypt 2012), attacks on Helios

### Takeaway
"Weak" Fiat-Shamir hashes only the prover's commitments, not the statement (the ciphertext, public key, and group parameters). This lets a malicious prover pick the statement adaptively after seeing the challenge, so the proofs become unsound or unextractable. In Helios this made it possible to forge ballot-validity proofs and decryption/tally proofs. The fix is "strong" Fiat-Shamir, which hashes the full statement together with the commitments. With strong proofs, Helios ballots become non-malleable and achieve ballot privacy without needing full CCA2 encryption.

### Cited Findings
- **Paper.** Bernhard, Pereira and Warinschi, "How not to Prove Yourself: Pitfalls of the Fiat-Shamir Heuristic and Applications to Helios," ASIACRYPT 2012, LNCS 7658, pp. 626–643. ePrint version 2016/771 — [IACR ePrint 2016/771](https://eprint.iacr.org/2016/771); [Springer chapter](https://rd.springer.com/chapter/10.1007/978-3-642-34961-4_38)
- **Central result.** The literature used two Fiat-Shamir variants without clearly separating them. The weak variant (statement not hashed) "yields unsound or unextractable proofs" when malicious provers choose statements adaptively. The strong variant (statement hashed) gives secure, adaptively sound NIZKs in the random oracle model — [ePrint 2016/771 abstract](https://eprint.iacr.org/2016/771)
- **Impact on Helios.** The paper says the weak Fiat-Shamir used in Helios "leads to several possible security breaches." It also shows that strong proofs make Helios's encryption-plus-proof non-malleable, which gives ballot privacy. This improves on earlier results that required CCA security — [ePrint 2016/771](https://eprint.iacr.org/2016/771)
- **Weak Fiat-Shamir is still common in deployed code (2023).** A survey of open-source proof-system implementations found 36 weak Fiat-Shamir implementations across 12 proof systems. The paper is Dao, Miller, Wright and Grubbs, "Weak Fiat-Shamir Attacks on Modern Proof Systems," IEEE S&P 2023. It concerns SNARK and Bulletproofs-type systems, not voting — [IACR news item, 16 May 2023](https://iacr.org/news/item/20703); [Trail of Bits disclosure blog](https://blog.trailofbits.com/2022/04/13/part-1-coordinated-disclosure-of-vulnerabilities-affecting-girault-bulletproofs-and-plonk/)
- **The same flaw class came back in sVote in 2019.** The Swiss Post/Scytl decryption proof had a Fiat-Shamir weakness that let a cheating authority produce a passing proof for the wrong plaintext — [CyberScoop, Mar 2019](https://cyberscoop.com/?p=34688). See Q2.

### Inferences
- **Mechanism (standard reasoning, consistent with the BPW abstract).** Take a Chaum-Pedersen proof that (g, h, a, b) is a DH tuple. If the challenge c = H(A, B) leaves out (h, a, b) or the public key, the prover can fix the commitments and c first, then solve for a statement such as b (or the public key h) that makes the verification equations hold. The result is a "proof" for a statement chosen after the fact, which may be false.
- **Consequences in Helios.**
  - Decryption proofs: a dishonest trustee can "prove" a wrong partial decryption, so a wrong tally passes the universal verifier.
  - Disjunctive (CDS) ballot proofs: a voter can make a ciphertext encrypting a value outside {0,1} (for example m = 2 or m = −1) look valid. This inflates or deflates a candidate's homomorphic tally.
  - Under-specified hash: ballots and proofs can be re-used or mauled, so ballot copying with a fresh-looking proof becomes possible (the privacy attack in Q3).
- **Status.** Real-election exploitation of the Helios weak Fiat-Shamir issue is not documented. Treat it as a theoretical or demonstrated-in-principle attack that was fixed in Helios (v4 moved to strong Fiat-Shamir; unverified in this session).

### Gaps
- The exact Helios attack constructions in BPW (for example, which public values the voter or trustee chooses adaptively, and whether the attack needs a malicious trustee who sets the election key) could not be quoted from the full text. The abstract was the only text available.
- The date and Helios version in which strong Fiat-Shamir was adopted were not confirmed from Helios release notes.

---

## Q2. Swiss Post / Scytl sVote (2019) and later Swiss Post findings (2021–2026)

### Takeaway
In March 2019 Lewis, Pereira and Teague, later joined by Haines, found two critical proof-level flaws in the Scytl/Swiss Post universally verifiable system:
1. A trapdoored commitment setup in the Bayer-Groth-style shuffle proof. The mixer could replace votes and still produce a valid shuffle proof.
2. A Fiat-Shamir flaw in the decryption proof. A cheating authority could "prove" decryption to the wrong plaintext and so turn valid votes into uncountable nonsense.

Both break universal verifiability and integrity, and the published paper also reports individual-verifiability failures. The same code family was used in NSW iVote. Swiss Post withdrew the system in 2019, rebuilt it, and reintroduced it from 2023 under a public bug bounty. No later public finding of comparable severity was found.

### Cited Findings
- **Paper.** Haines, Lewis, Pereira and Teague, "How not to prove your election outcome," IEEE S&P 2020, DOI 10.1109/SP40000.2020.00048. Abstract: there are failures in both individual and universal verifiability (as defined in Swiss Federal Ordinance 161.116), caused by "mistaken implementations of cryptographic components." These allow "proofs" of an accurate outcome that pass verification even though votes were manipulated. The findings are "immediately relevant to systems in use in Switzerland and Australia, and probably also elsewhere" — [Open Privacy research page](https://openprivacy.ca/research/HowNotToProveYourElectionOutcome-IEEESP2020/); [IEEE CSDL](https://computer.org/csdl/proceedings-article/sp/2020/349700b042/1j2Lg4wdalG); [Sarah Jamie Lewis blog](https://sarahjamielewis.com/log/2020/how-not-to-prove-your-election-outcome.html); [preprint PDF](https://openprivacy.ca/assets/how-not-to-prove-your-election-outcome-preprint.pdf)
- **Code review timing.** The authors examined the Swiss Post source code in early 2019, after it was released for the public intrusion test — [search summary of the S&P paper](https://openprivacy.ca/research/HowNotToProveYourElectionOutcome-IEEESP2020/)
- **Flaw 1: shuffle proof.** It "could allow hackers to replace legitimate votes with fraudulent ones." Swiss Post said in March 2019 that it had been resolved — [CyberScoop](https://cyberscoop.com/?p=34688)
- **Flaw 1 was known since 2017.** Swiss Post said the vulnerability was first identified in 2017 but was not fully addressed by Scytl — [SecurityWeek](https://www.securityweek.com/serious-crypto-flaw-affects-swiss-australian-e-voting-systems/amp/)
- **Flaw 2: decryption proof (Fiat-Shamir).** It "allows a cheating authority to produce a proof of proper decryption, which passes verification, but declares something other than the true plaintext," and could be used "to change valid votes into nonsense that could not be counted." Published Monday 25 March 2019 by Lewis, Pereira and Teague — [CyberScoop](https://cyberscoop.com/?p=34688)
- **Australia.** The NSW Electoral Commission uses the same Scytl system. It said it was not affected by the second (decryption-proof) vulnerability — [CyberScoop](https://cyberscoop.com/?p=34688)
- **Researcher caveat.** The team said they "only inspected a small fraction of this voting system" — [CyberScoop](https://cyberscoop.com/?p=34688)
- **Addendum.** A March 2019 addendum by the same team is hosted at Fribourg — [CVA Fribourg addendum](https://cva.unifr.ch/content/addendum-how-not-prove-your-election-outcome). The site was unreachable when fetched (connection refused), so its contents were not verified.
- **Bug bounty results.** Swiss Post publishes results on GitLab:
  - Private programme: 39 reports, 9 confirmed — [GitLab issue #18](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/18)
  - Periodic updates for 2021–2025 — [Dec 2021 #32](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/32); [Mar 2022 #35](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/35); [Dec 2022 #44](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/44); [Mar 2023 #46](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/46)
  - 30 Sep 2025 update: a further €4,500 paid since the previous update — [GitLab #75](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/75)
  - The YesWeHack programme lists about 396 reports — [YesWeHack](https://yeswehack.com/programs/swiss-post-evoting)
- **2025–2026 public intrusion tests.** The 2026 test had 85 reports, 6 confirmed, and no critical findings. The one "high" finding affected availability of the voting server, not vote security — [GitLab 2026 PIT #81](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/work_items/81); [GitLab 2025 PIT #74](https://gitlab.com/swisspost-evoting/e-voting/e-voting-documentation/-/issues/74); [Swiss Post media release](https://medien.post.ch/en/hacker-test-passed-no-critical-vulnerabilities-found-in-swiss-post-s-e-voting-system)
- **2022 independent assessment.** An EPFL DEDIS student vulnerability assessment of the Post e-voting system — [Zubkov 2022 report](https://www.epfl.ch/labs/dedis/wp-content/uploads/2022/07/report-2022-1-zubkov-vulnerability-assessment-post-evoting.pdf). Contents were not reviewed in this session.
- **2026 claim (low confidence, unvetted).** A single-author Zenodo preprint (June 11, 2026) claims a "transcript binding failure" in DecryptionProofService of Swiss Post crypto-primitives v1.5.2.1. It says the Fiat-Shamir challenge is computed over (phi, m) and leaves out the gamma component of the ElGamal ciphertext, so a proof could verify for a different ciphertext with the same phi and m. It says the issue was reported to Swiss Post on 10 Mar 2026 (YWH-R879012). The page gives no vendor confirmation, no concrete attack outcome, and no patch status — [Zenodo 10.5281/zenodo.20641395](https://zenodo.org/records/20641395)

### Inferences
- **Flaw 1 mechanism (standard description, matches the "replace votes" impact).** Bayer-Groth shuffle proofs rely on Pedersen-style commitment keys whose generators must have unknown discrete-log relations. The sVote code derived the generators so that whoever set them up could know those relations. That makes the commitments trapdoor (equivocable), so a malicious mixer can open them to a fake permutation and "prove" a shuffle whose outputs are not a permutation and re-encryption of the inputs. The fix is to derive generators verifiably, for example by hashing to the group with nothing-up-my-sleeve seeds.
- **Flaw 2.** This is the BPW weak Fiat-Shamir problem (Q1) appearing again in a deployed national system seven years later. It shows that the lesson had not reached industrial implementers.
- **2026 Zenodo claim.** If the claim is accurate, leaving gamma out of the hash matters for proofs of (partial) decryption, because gamma determines the decryption share. It may still be harmless in the protocol context, for example if gamma is bound elsewhere in the transcript. Treat it as unconfirmed and single-source.
- **Real-world status of the 2019 flaws.** They were found in code under public review and before or around deployment. No exploitation in a real Swiss vote is documented. Swiss Post suspended the system for the June 2019 votes. That last fact is from background knowledge and should be verified, for example against the Swiss Post media archive.

### Gaps
- The precise code details of Flaw 1 (how the commitment generators were derived) and Flaw 2 (exact hash inputs omitted) could not be quoted because the PDF could not be text-extracted. The preprint PDF linked above has the full details.
- The S&P paper's individual-verifiability failures (the return-code / cast-as-intended path) were not detailed here.
- Federal Chancellery expert examination reports (2021–2022; examiners included Haines, Pereira, Teague and others) were not fetched. Their findings on the redesigned system should be checked on the bk.admin.ch e-voting pages.
- No reliable source was found on Swiss Post findings of 2023–2025 that broke proof soundness. The 2025 bounty payouts were small (€4,500 total), which suggests low or medium severity.

---

## Q3. Ballot copying, replay and malleability (Cortier & Smyth; homomorphic malleability; weeding)

### Takeaway
Ballots that are encryptions plus a proof which is not bound to the voter, and which are malleable, can be copied or re-randomized and re-cast. Copying a target voter's ballot one or more times amplifies that voter's contribution to the homomorphic tally, and that reveals how the voter voted (a privacy break). The defenses are ballot weeding (reject duplicate or related ciphertexts), binding voter identity or credentials into the proof hash, and non-malleable (strong Fiat-Shamir / Signed-ElGamal / TDH2-style) ballots.

### Cited Findings
- **Paper.** Cortier and Smyth, "Attacking and fixing Helios: An analysis of ballot secrecy," IEEE CSF 2011; extended version in Journal of Computer Security 2013 — [Cortier publication page](https://members.loria.fr/VCortier/files/Publications/b2hd-Helios-CSF11.html); [HAL inria-00638556](https://hal.archives-ouvertes.fr/inria-00638556); [JCS](https://content.iospress.com/articles/journal-of-computer-security/jcs458)
- **Attack.** Helios lacked ballot independence. An adversary replays a voter's ballot (or a variant of it), and the replayed ballot "magnifies the voter's contribution to the election outcome," which violates privacy. It was demonstrated in a mock election on the real Helios software. The fix was to identify and discard replayed ballots, and it was proved to satisfy ballot secrecy in the applied pi calculus — [HAL](https://hal.archives-ouvertes.fr/hal-00732899); [CSF'11 PDF](https://lsv.ens-paris-saclay.fr/Projects/anr-avote/PUBLIS/CS-csf11.pdf)
- **JCS 2013 refinement.** Independence and privacy are distinct properties, and non-malleability is stronger than independence — [Cortier page](https://members.loria.fr/VCortier/files/Publications/b2hd-JCS2012-Ben.html)
- **Variant: replay of abstention ballots.** Smyth (ePrint 2012/185) describes a related flaw against voters who abstain, which comes from the lack of independence combined with homomorphic ElGamal. The author calls it "largely theoretical" — [IACR ePrint 2012/185](https://eprint.iacr.org/2012/185)
- **Re-voting exploited.** "Exploiting re-voting in the Helios election system" shows further attacks that exploit Helios's re-vote handling — [arXiv 1612.04099](https://ar5iv.labs.arxiv.org/html/1612.04099)
- **Was the fix adopted?** A Carleton student write-up claims neither fix (weeding, or binding voter IDs) was adopted by Helios. This conflicts with the authors' description of a fixed protocol. It is a low-quality source — [Carleton comps 2021](https://cs.carleton.edu/cs_comps_archive/2021/votingmachines/final-results/cortier.html)
- **Non-malleability as the root fix.** BPW show that strong Fiat-Shamir proofs make Helios ballots non-malleable and enough for ballot privacy — [ePrint 2016/771](https://eprint.iacr.org/2016/771)

### Inferences
- **Homomorphic malleability (standard reasoning).** Exponential ElGamal (g^r, h^r g^m) can be mauled:
  - Multiplying by (g^s, h^s g^k) gives an encryption of m + k. This shifts or flips a vote if the per-candidate validity proof is not re-checked, or is forgeable under weak Fiat-Shamir.
  - Multiplying by (g^s, h^s) re-randomizes the ciphertext into a "fresh" copy that naive duplicate-ciphertext weeding does not catch.
  - The defenses are: validity proofs that are sound and bound to the exact ciphertext and the voter or credential, and weeding that also rejects re-used proof commitments or binds a voter identifier into the hash.
- **Belenios.** Belenios builds in voter-credential signatures, partly because of these lessons (not verified in this session).

### Gaps
- No primary source was fetched on how Helios v4 / Helios-C / Belenios actually weed or bind ballots, or for the Bernhard, Cortier, Pereira, Smyth and Warinschi "Adapting Helios for provable ballot privacy" (ESORICS 2011) line of work.

---

## Q4. Clash attacks and other verifiability failures (bulletin board stuffing, Benaloh challenge)

### Takeaway
Clash attacks (Küsters, Truderung, Vogt, S&P 2012) break individual verifiability. A corrupted server or voting platform gives several voters the same receipt or ballot, so each voter "verifies" the same bulletin-board entry, and the authority can stuff the freed slots. Later work (Baloglu et al., CSF 2021) shows that clash-style and integrity attacks still apply to Helios and Belenios under revoting and corrupted server or platform assumptions. Benaloh cast-or-audit challenges provide only probabilistic, strategy-dependent assurance.

### Cited Findings
- **Paper.** Küsters, Truderung and Vogt, "Clash Attacks on the Verifiability of E-Voting Systems," IEEE S&P 2012, pp. 395–409. It analyzes ThreeBallot, VAV, Wombat and a Helios variant, and gives countermeasures and a formal verifiability definition — [IACR ePrint 2012/116](https://eprint.iacr.org/2012/116)
- **Follow-up.** Baloglu, Bursuc, Mauw and Pang, "Election Verifiability Revisited: Automated Security Proofs and Attacks on Helios and Belenios," CSF 2021. They mount a clash via a clash on public credentials when the server and voting platforms are corrupted, and find further attacks on individual verifiability and result integrity. They also argue that the earlier countermeasure of requiring ballots from different voters to be distinct (Cortier et al., ESORICS 2014) fails once revoting is allowed — [IACR ePrint 2020/982](https://eprint.iacr.org/2020/982/20200818:083339); [CSF 2021 slides](https://www.ieee-security.org/TC/CSF2021/slides/session-3-paper-82-Baloglu%202021-06-15%2000.06.01.pdf); [CSF21 paper PDF](https://satoss.uni.lu/jun/papers/CSF21.pdf)
- **Helios bulletin-board and verification-layer flaws (Chang-Fong and Essex, ACSAC 2016).** They found:
  1. A malicious election official could publish arbitrary results while the proofs still verified (an integrity and universal-verifiability break).
  2. A malicious voter could cast a malformed "poisoned" ballot that blocks the tally (denial of service on tallying).
  3. An attacker could covertly cast a ballot on a voter's behalf (ballot stuffing / vote stealing).
  4. A random-number-generation bias weakened ciphertext indistinguishability (privacy).

  All were reported to the Helios team and fixed — [Western WhisperLab blog](https://whisperlab.org/blog/2016/security-analysis-of-helios.html); [ACSAC 2016 program](https://acsac.org/2016/program-files/s132.html); [NSF PAR copy](https://par.nsf.gov/servlets/purl/10097627)
- **Benaloh challenge strategies.** Game-theoretic analysis shows the assurance depends on voter strategy, and a cheating device can exploit predictable audit behaviour — [arXiv 2307.03258 "Pretty Good Strategies for Benaloh Challenge"](https://arxiv.org/pdf/2307.03258)
- **NSW iVote 2015.** iVote was advertised as verifiable. Halderman and Teague showed that a third-party JavaScript host was vulnerable to FREAK, so a man-in-the-middle attacker could inject JavaScript and manipulate votes; they demonstrated this on the practice server. They also identified verification flaws. Teague told the NSW Parliament: "iVote was supposed to be verifiable … It wasn't." This was transport-layer rather than ZK-proof, but it shows the verification mechanism could be bypassed — [arXiv 1504.05646](https://www.arxiv.org/abs/1504.05646); [Princeton CITP blog, 22 Mar 2015](https://blog.citp.princeton.edu/2015/03/22/ivote-vulnerability/); [NSW Parliament submission](https://www.parliament.nsw.gov.au/ladocs/submissions/48691/Submission%2002%20-%20Dr%20Teague%20and%20Prof%20Gore.PDF); [EFF](https://www.eff.org/deeplinks/2015/04/new-south-wales-attacks-researchers-who-warned-internet-voting-vulnerabilities)

### Inferences
- Integrity attacks on the Helios verification layer (Chang-Fong and Essex, issue 1) most likely come from the verifier not validating group parameters or proof inputs, which is a soundness gap in the verification step rather than in the proof system. The full paper was not read, so this is not confirmed.
- **Recurring pattern.** Universal verifiability fails when what the verifier checks does not exactly match what the proof proves:
  - statement not hashed (BPW, sVote decryption)
  - parameters not validated (Helios 2016)
  - commitment key trapdoored (sVote shuffle)

### Gaps
- No primary source was fetched for the 2014 Cortier, Galindo, Glondu and Izabachène Helios-C / credential-based clash fix, beyond its mention in Baloglu et al.
- No source was found that documents clash attacks in a real election.

---

## Q5. Soundness and implementation bugs across deployed systems (Helios, Belenios, ElectionGuard, Verificatum, Estonia IVXV, Norway, iVote, DC 2010)

### Takeaway
Documented proof-soundness and implementation bugs exist for Helios (2012 weak Fiat-Shamir; 2016 Chang-Fong and Essex), Scytl sVote/iVote (2019), and Belenios (CSF 2021 verifiability attacks under strong corruption). For ElectionGuard, this session found no public report of a soundness break. It found only specification-versus-implementation mismatches in GitHub issues (for example, Schnorr-proof challenge computation) and formal verification work. Estonia, Norway, Verificatum and the DC 2010 pilot were not confirmed from primary sources in this session.

### Cited Findings
- **Helios.**
  - Weak Fiat-Shamir — [ePrint 2016/771](https://eprint.iacr.org/2016/771)
  - Verification-layer integrity, poisoned-ballot, impersonation and RNG-bias flaws, all fixed — [WhisperLab](https://whisperlab.org/blog/2016/security-analysis-of-helios.html)
  - Replay — [Cortier-Smyth](https://hal.archives-ouvertes.fr/inria-00638556)
- **Belenios.** Attacks on individual verifiability and result integrity under a corrupted server and platform — [ePrint 2020/982](https://eprint.iacr.org/2020/982/20200818:083339)
- **Scytl sVote (CH) / iVote (NSW).** Trapdoored shuffle commitments, and weak Fiat-Shamir in the decryption proof. NSWEC said it was not affected by the second flaw — [CyberScoop](https://cyberscoop.com/?p=34688); [SecurityWeek](https://www.securityweek.com/serious-crypto-flaw-affects-swiss-australian-e-voting-systems/amp/)
- **ElectionGuard (Microsoft / Election Tech Initiative).**
  - GitHub issues report that the SchnorrProof challenge specification and implementation do not match, and that Specification 1.1's extended crypto_hash does not match the implementation. Security impact was not established — [ElectionGuard GitHub issues](https://www.github.com/Election-Tech-Initiative/electionguard/issues)
  - MITRE's independent verifier (spec 1.1) points to the specific verification equations a record violates — [MITRE ElectionGuard Verifier](https://mitre.github.io/ElectionGuardVerifier.jl)
  - Design and deployment lessons from the designers — [Benaloh et al., USENIX Security 2024](https://usenix.org/system/files/usenixsecurity24-benaloh.pdf)
  - EAC-related report — [ElectionGuard EAC report](https://www.electionguard.vote/images/EAC%20Report%20Final.pdf)
  - A machine-checked proof of the verifiability of ElectionGuard transcripts, with an extracted verifier — [Springer DOI 10.1007/978-3-030-70852-8_4](https://dx.doi.org/10.1007/978-3-030-70852-8_4)
- **NSW iVote 2015.** FREAK/JavaScript injection, and broken verification — [arXiv 1504.05646](https://arxiv.org/pdf/1504.05646)
- **NSW iVote code review.** NSWEC published a redacted code review report — [NSWEC code review report 7](https://www.elections.nsw.gov.au/getmedia/8a91f32e-87c5-402a-aea8-c860c1b61988/code-review-report-nswec-7-redacted.pdf). Contents were not reviewed.

### Inferences
- **ElectionGuard.** A mismatch between the specification and the implementation in how the Schnorr challenge is computed is exactly the precondition for verifier disagreement, or for weak Fiat-Shamir if statement elements are dropped. It deserves checking, but no exploit was reported.
- **Common root causes:**
  1. Fiat-Shamir hash inputs that are incomplete.
  2. Common reference strings or commitment keys with possible trapdoors.
  3. Missing group-membership and parameter validation in verifiers.
  4. Ballot proofs not bound to voter identity.

### Gaps (not confirmed in this session — leads only, from background knowledge)
- **Washington DC 2010 Digital Vote-by-Mail pilot.** Wolchok, Wustrow, Isabel and Halderman (FC 2012) took over the server via shell injection in a PDF-ballot filename handler and changed votes. This was an implementation bug rather than a ZK-proof flaw. Likely URL: jhalderm.com/pub/papers/dcvoting-fc12.pdf (not fetched).
- **Norway 2011/2013.** A reported randomness bug in which some ballots were encrypted with flawed randomness (Gjøsteen protocol). Not verified.
- **Estonia IVXV.** Springall et al. (CCS 2014) covers operational security, which is out of scope. Not fetched: any proof-level findings on IVXV (for example, analyses of its verification app or mix-net proof, 2017–2025).
- **Verificatum.** No reports of soundness bugs were found. Verificatum's verifier is used by other systems (for example, it was used to verify the Swiss Post shuffle). Not verified.
- **NSW iVote 2021.** The outage that led the NSW Supreme Court to void three local-government results is not a proof attack. No source was fetched for it.
- eprint 2024/955 appeared in searches but its content was not checked.

---

## Q6. ElectionGuard bug bounty / audit findings

### Takeaway
No published third-party audit or bug-bounty disclosure was found reporting a cryptographic soundness or privacy break in ElectionGuard (spec 1.x or 2.0). The public record shows specification/implementation mismatch issues on GitHub, an independent MITRE verifier, formal verification of the transcript verifier, and designer-authored deployment reports.

### Cited Findings
- No published security audit reporting a verifier bug or vulnerability in ElectionGuard 2.0 was found. The closest results were GitHub issues on challenge-hash mismatches — [ElectionGuard GitHub issues](https://www.github.com/Election-Tech-Initiative/electionguard/issues)
- Formal and independent verification: [machine-checked verifier, Springer](https://dx.doi.org/10.1007/978-3-030-70852-8_4); [MITRE verifier](https://mitre.github.io/ElectionGuardVerifier.jl)
- Deployment experience: [Benaloh et al., USENIX Security 2024](https://usenix.org/system/files/usenixsecurity24-benaloh.pdf)

### Inferences
- Because no published findings were located, ElectionGuard's record should be described as having no known public soundness breaks, not as audited and secure. Microsoft's bug-bounty scope for ElectionGuard was not confirmed.

### Gaps
- The ElectionGuard GitHub security advisories and any Microsoft MSRC bounty listing were not fetched.
- A 2025–2026 independent audit, if any exists, was not found.
