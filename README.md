# Secure Electronic Voting Machine (Secure-EVM)

A Python-based, end-to-end verifiable electronic voting system that demonstrates how cryptography can protect ballot privacy, integrity, and election results. Votes are tallied while encrypted, and only the final totals are decrypted by a quorum of trustees.

## System Architecture

![Secure-EVM election pipeline](pipeline.svg)

## Cryptographic Features

| Mechanism | Purpose |
| --- | --- |
| P-256 ElGamal | Encrypts ballots and enables homomorphic tallying. |
| Zero-knowledge proofs | Validates ballots without revealing voter choices. |
| Ed25519 signatures | Authenticates ballots and public records. |
| 2-of-3 threshold decryption | Requires two trustees to decrypt the final tally. |
| TLS 1.3 | Protects network communication. |
| Signed, hash-chained bulletin board | Supports independent verification of election records. |

## Attack Simulations

| # | Attack | Demonstrated result |
| --- | --- | --- |
| 1 | Network eavesdropping | TLS protects ballot contents. |
| 2 | Malicious ballots | Zero-knowledge proofs reject invalid votes. |
| 3 | Replay, tampering, and ballot copying | Signature, proof, and voter checks reject attacks. |
| 4 | Double voting | Only one ballot per voter is accepted. |
| 5 | Vote selling | Some techniques are blocked; retained randomness remains a limitation. |
| 6 | Trustee decryption oracle | Trustees refuse unauthorized decryption requests. |
| 7 | Man-in-the-middle | TLS pinning and signed receipts detect interference. |
| 8 | Weak Fiat-Shamir proofs | Weak verifiers are fooled; the project verifier rejects forged proofs. |
| 9 | Signature nonce reuse | Demonstrates Schnorr key recovery; Ed25519 avoids reliance on random signing nonces. |
| 10 | Small cryptographic groups | Toy keys are recovered, illustrating the motivation for P-256. |
| 11 | Slowloris denial of service | Temporary disruption; service recovers after timeouts. |

Attack scripts are available in [`attacks/`](attacks/).

## Quick Start

Install dependencies and run the complete election and attack demonstration:

```bash
pip install -r requirements.txt
bash run_demo.sh
```

The demo takes approximately one minute. The public election records can also be independently checked using `python3 verify.py` after an election is completed.

## Research and Limitations

This project is an educational prototype, not a production-ready voting system. It does not provide full receipt-freeness, coercion resistance, or post-quantum security, and its demonstration key generation and curve implementation have deployment limitations.

For detailed cryptographic explanations, attack analysis, and limitations, see the [research report](docs/research_report.md).
