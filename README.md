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

## Security Testing

The project includes 11 attack simulations covering eavesdropping, ballot manipulation, replay, double voting, vote selling, trustee misuse, man-in-the-middle attacks, weak proofs, nonce reuse, weak cryptographic groups, and denial of service.

These demonstrations evaluate the system's defenses and highlight remaining security limitations.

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
