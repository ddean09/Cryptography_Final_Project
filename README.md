# Secure Electronic Voting Machine (Secure-EVM)

A Python-based electronic voting system demonstrating how cryptographic techniques can protect ballot confidentiality, integrity, voter authentication, and election tallying. The project also includes simulated attacks to demonstrate the system's security mechanisms.

## System Architecture

![Secure-EVM System Architecture](./evm_architecture.svg)

## Cryptographic Implementation

- **ElGamal Encryption:** Encrypts individual votes and enables homomorphic tallying without decrypting individual ballots.
- **Schnorr Digital Signatures:** Authenticates voters and verifies ballot integrity.
- **Zero-Knowledge Proofs (ZKPs):** Verifies that each ballot contains exactly one valid vote without revealing the selected candidate.
- **Double-Voting Prevention:** Tracks voters who have successfully submitted ballots and rejects duplicate submissions.

## Attack Simulations

| Attack | Security mechanism demonstrated |
| --- | --- |
| Eavesdropping | Ballot confidentiality through ElGamal encryption |
| Malicious ballot | Ballot validation and zero-knowledge proofs |
| Replay/Tampering (forged ballot) | Schnorr signature verification |
| Double voting | Duplicate voter detection |

## Running the Project

Requires Python 3. Run the following from the repository root:

```bash
cd secure-evm-elgamal
python3 setup_election.py
python3 server.py
```

Save the trustee secret key displayed during setup securely. In a separate terminal, from the same directory, submit a vote:

```bash
python3 voter.py --id voter_1 --choice 0
```

Candidate options: `0` = Alice, `1` = Bob, `2` = Carol.

Stop the server using `Ctrl+C` to save the encrypted tally, then decrypt the results using the trustee key:

```bash
python3 trustee.py
```

Attack simulation scripts are available in `secure-evm-elgamal/attacks/`.

## Project Purpose

Developed as an educational cryptography project to demonstrate the application of encryption, digital signatures, zero-knowledge proofs, and adversarial testing in electronic voting systems. This prototype is not intended for production elections.
