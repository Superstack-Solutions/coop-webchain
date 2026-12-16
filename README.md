# SuperStack Co-op Mini WebChain

**Cooperative, Git-backed Mini WebChains for decentralized storage & availability of verified data.**

Built by [SuperStack Solutions](https://superstack.solutions) to power multi-party data availability across **EviSign (`evisign.net`)** and **Truth Pipeline (`truthpipeline.com`)** without relying on a single server or exposing plaintext PII.

---

## Why Co-op Mini WebChains?
Standard blockchains are expensive for real files, while centralized cloud buckets are a single point of failure. A **Co-op Mini WebChain** lets any group (notary co-ops, law firms, investigative newsrooms, or enterprise partners) spin up a lightweight, topic-scoped Git repository where every peer mirrors and verifies the same cryptographic chain:

- **Zero External Dependencies:** Pure Node.js 20+ built-ins (`node:crypto`) + standard `git`.
- **Tamper-Evident Hash Chain:** Every block is hash-chained with **96-char SHA-384** (`prev_sha384 -> block_sha384`) and signed with **Ed25519** (+ automatic **NIST FIPS 204 ML-DSA-65** post-quantum co-signatures when OpenSSL 3.5+ is present).
- **Zero-PII Cooperative Storage:** Files are encrypted with per-blob **AES-256-GCM** before pinning (`blobs/<ciphertext_sha384>.enc`). Co-op peers replicate and serve the encrypted blobs without ever seeing plaintext contents.
- **Cryptographic Proof-of-Availability:** Peers sign `PEER_AVAILABILITY` blocks proving they still hold the exact `SHA-384` bytes on disk.
- **Standard Git Mirroring:** Any peer can mirror a mini chain over HTTPS or SSH with ordinary `git clone` / `git pull`.

---

## Quick Start

```bash
# Run the automated verification & tamper-detection test suite
npm test

# Create a new Co-op Mini WebChain
node bin/coop-webchain.mjs init tx-notary-coop-01 "Texas Notary Co-op #1"

# Encrypt & pin a verified file (returns the one-time DEK to keep offline)
node bin/coop-webchain.mjs pin tx-notary-coop-01 ./README.md

# Verify the entire hash chain, signatures, and pinned blobs
node bin/coop-webchain.mjs verify tx-notary-coop-01
# Verify the live SuperStack website's 7-Line WebProof (zero-trust!)
node bin/coop-webchain.mjs verify-site https://superstack.solutions/
```

---

## 7-Line Proof of Real Website (`SUPERSTACK-WEBPROOF-V1`)
Every signed page carries a 7-line cryptographic header at lines 1–7 (`<!DOCTYPE html>` + domain + `body_sha384` of lines 8 → EOF + `key_id` + UTC timestamp + offline `Ed25519` signature). Modifying even 1 byte anywhere on the page or copying lines 1–7 to another domain causes `verify-site` to fail immediately.

The official SuperStack public verification key is published at `trust/superstack_webproof_public.pem` (the private key stays strictly offline).

---

## Block Schema (`superstack:coop-mini-webchain:v1`)
Each block is written as `blocks/00000N.json` and appended to `chain.jsonl`:
- `GENESIS` — Mini chain manifest, quorum policy, and founder public key.
- `PEER_JOINED` — Registers a co-op mirror peer's `Ed25519` public key.
- `BLOB_PINNED` — Anchors `ciphertext_sha384` + `plaintext_sha384` for an encrypted blob.
- `PEER_AVAILABILITY` — Peer-signed attestation that the exact `ciphertext_sha384` bytes are intact on disk.

## License
MIT © 2026 SuperStack Solutions
