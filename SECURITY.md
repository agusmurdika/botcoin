# Security Policy

## Supported Scope

BotCoin (`v0.3.0`) is currently a **testnet-ready** Post-Quantum-Ready blockchain implementation. It has **not** yet undergone an independent third-party security audit and must **not** be used to secure real funds on a value-bearing mainnet.

| Version | Status | Security Fixes |
|---|---|---|
| `0.3.x` | Active (Testnet / Post-Quantum) | Supported |
| `< 0.3.0` | Superseded | Unsupported |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report suspected vulnerabilities privately using one of the following channels:
1. **GitHub Private Security Advisories**: Use the **"Report a vulnerability"** button in the repository's **Security** tab (`https://github.com/agusmurdika/botcoin/security/advisories/new`).
2. Include in your report:
   - Affected component (`botcoin-core`, `botcoin-node`, PQ cryptography, P2P, wallet, storage, consensus)
   - Reproduction steps, proof-of-concept input, or fuzz crash artifact
   - Estimated impact (consensus split, double spend, signature forgery, MITM/downgrade, DoS/OOM, key leak)

We aim to acknowledge reports within 72 hours and coordinate disclosure once a fix and regression test are verified.

## Security Documentation

- [Post-Quantum Security & Crypto Inventory](docs/POST_QUANTUM_SECURITY.md)
- [Quantum Threat Model](docs/QUANTUM_THREAT_MODEL.md)
- [Node Security Architecture & RPC Policy](docs/SECURITY.md)
- [Classical Threat Model](docs/THREAT_MODEL.md)
