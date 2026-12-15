/**
 * SuperStack Co-op Mini WebChain Engine
 *
 * Lightweight, zero-dependency Git-backed cooperative proof ledger:
 * - Append-only SHA-384 hash-chained blocks (blocks/000000.json + chain.jsonl)
 * - Ed25519 signatures (built-in Node crypto) + optional NIST FIPS 204 ML-DSA-65 co-signatures (OpenSSL 3.5+)
 * - Zero-PII ledger: stores only SHA-384 digests, peer IDs, record types, and UTC timestamps
 * - Cooperative encrypted blob storage: AES-256-GCM ciphertext pinned by ciphertext SHA-384 so
 *   mirroring co-op peers verify and serve availability without ever seeing plaintext PII
 * - Standard Git repository per mini chain so peers mirror via `git pull` / `git push`
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export function sha384Hex(input) {
  return crypto.createHash('sha384').update(input).digest('hex');
}

function nowUtcIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function sanitizeChainId(chainId) {
  const clean = String(chainId || '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{1,62}$/.test(clean)) {
    throw new Error('chainId must be 2–63 lowercase alphanumeric characters, hyphens, or underscores');
  }
  return clean;
}

function runGit(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    timeout: 15000,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'SuperStack Co-op WebChain',
      GIT_AUTHOR_EMAIL: 'webchain@superstack.solutions',
      GIT_COMMITTER_NAME: 'SuperStack Co-op WebChain',
      GIT_COMMITTER_EMAIL: 'webchain@superstack.solutions'
    }
  }).trim();
}

function trySignMlDsa65(dataStr, keyDir) {
  const privPath = path.join(keyDir, 'node_mldsa65.pem');
  const pubPath = path.join(keyDir, 'node_mldsa65.pub');
  try {
    if (!fs.existsSync(privPath)) {
      execFileSync('openssl', ['genpkey', '-algorithm', 'ML-DSA-65', '-out', privPath], { stdio: 'pipe' });
      try { fs.chmodSync(privPath, 0o600); } catch {}
    }
    if (!fs.existsSync(pubPath)) {
      execFileSync('openssl', ['pkey', '-in', privPath, '-pubout', '-out', pubPath], { stdio: 'pipe' });
      try { fs.chmodSync(pubPath, 0o644); } catch {}
    }
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'coop-pqc-'));
    try {
      const msgFile = path.join(tmp, 'msg.bin');
      const sigFile = path.join(tmp, 'msg.sig');
      fs.writeFileSync(msgFile, Buffer.from(dataStr, 'utf8'), { mode: 0o600 });
      execFileSync('openssl', ['pkeyutl', '-sign', '-inkey', privPath, '-rawin', '-in', msgFile, '-out', sigFile], { stdio: 'pipe' });
      const pubPem = fs.readFileSync(pubPath, 'utf8');
      return {
        algorithm: 'ML-DSA-65',
        nist_standard: 'FIPS 204',
        public_key_sha384: sha384Hex(pubPem),
        signature_base64: fs.readFileSync(sigFile).toString('base64')
      };
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  } catch {
    return null; // OpenSSL < 3.5 falls back gracefully to Ed25519-only
  }
}

function canonicalBlockPayload(b) {
  return JSON.stringify({
    schema: b.schema,
    chain_id: b.chain_id,
    height: b.height,
    timestamp_utc: b.timestamp_utc,
    prev_sha384: b.prev_sha384,
    record_type: b.record_type,
    ref_id: b.ref_id,
    payload_sha384: b.payload_sha384,
    meta: b.meta || {},
    key_id: b.key_id
  });
}

export class CoopWebChainStore {
  constructor({ dataDir, keyDir }) {
    if (!dataDir || !keyDir) throw new Error('dataDir and keyDir are required');
    this.dataDir = path.resolve(dataDir);
    this.keyDir = path.resolve(keyDir);
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o755 });
    fs.mkdirSync(this.keyDir, { recursive: true, mode: 0o700 });
    this._keys = null;
  }

  getNodeKeys() {
    if (this._keys) return this._keys;
    const privFile = path.join(this.keyDir, 'node_ed25519_private.pem');
    const pubFile = path.join(this.keyDir, 'node_ed25519_public.pem');
    if (fs.existsSync(privFile) && fs.existsSync(pubFile)) {
      const privPem = fs.readFileSync(privFile, 'utf8');
      const pubPem = fs.readFileSync(pubFile, 'utf8');
      this._keys = {
        privateKey: crypto.createPrivateKey(privPem),
        publicKey: crypto.createPublicKey(pubPem),
        publicKeyPem: pubPem.trim(),
        keyId: sha384Hex(pubPem.trim()).slice(0, 16)
      };
      return this._keys;
    }
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    fs.writeFileSync(privFile, privPem, { mode: 0o600 });
    fs.writeFileSync(pubFile, pubPem, { mode: 0o644 });
    this._keys = {
      privateKey,
      publicKey,
      publicKeyPem: pubPem.trim(),
      keyId: sha384Hex(pubPem.trim()).slice(0, 16)
    };
    return this._keys;
  }

  chainPath(chainId) {
    return path.join(this.dataDir, sanitizeChainId(chainId));
  }

  listMiniChains() {
    if (!fs.existsSync(this.dataDir)) return [];
    return fs.readdirSync(this.dataDir, { withFileTypes: true })
      .filter((d) => d.isDirectory() && fs.existsSync(path.join(this.dataDir, d.name, 'genesis.json')))
      .map((d) => JSON.parse(fs.readFileSync(path.join(this.dataDir, d.name, 'genesis.json'), 'utf8')));
  }

  createMiniChain({ chainId, name, topic = 'verified-data', quorum = 2 }) {
    const id = sanitizeChainId(chainId);
    const dir = this.chainPath(id);
    if (fs.existsSync(path.join(dir, 'genesis.json'))) {
      throw new Error(`Mini WebChain '${id}' already exists`);
    }
    fs.mkdirSync(path.join(dir, 'blocks'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'blobs'), { recursive: true });

    const keys = this.getNodeKeys();
    const ts = nowUtcIso();
    const genesisManifest = {
      schema: 'superstack:coop-mini-webchain:v1',
      chain_id: id,
      name: String(name || id).trim().slice(0, 120),
      topic: String(topic).trim().slice(0, 80),
      quorum: Math.max(1, Number(quorum) || 2),
      created_at_utc: ts,
      founder_key_id: keys.keyId,
      founder_public_key_pem: keys.publicKeyPem
    };

    const peers = [
      {
        peer_id: `founder-${keys.keyId.slice(0, 8)}`,
        role: 'founder',
        key_id: keys.keyId,
        public_key_pem: keys.publicKeyPem,
        joined_at_utc: ts
      }
    ];

    runGit(dir, ['init', '-b', 'main']);
    runGit(dir, ['config', 'user.name', 'SuperStack Co-op WebChain']);
    runGit(dir, ['config', 'user.email', 'webchain@superstack.solutions']);

    fs.writeFileSync(path.join(dir, 'genesis.json'), `${JSON.stringify(genesisManifest, null, 2)}\n`, 'utf8');
    fs.writeFileSync(path.join(dir, 'peers.json'), `${JSON.stringify(peers, null, 2)}\n`, 'utf8');

    const genesisBlock = this._buildSignedBlock({
      chainId: id,
      height: 0,
      prevSha384: '0'.repeat(96),
      recordType: 'GENESIS',
      refId: id,
      payloadSha384: sha384Hex(JSON.stringify(genesisManifest)),
      meta: { name: genesisManifest.name, topic: genesisManifest.topic, quorum: genesisManifest.quorum }
    });

    fs.writeFileSync(path.join(dir, 'blocks', '000000.json'), `${JSON.stringify(genesisBlock, null, 2)}\n`, 'utf8');
    fs.writeFileSync(path.join(dir, 'chain.jsonl'), `${JSON.stringify(genesisBlock)}\n`, 'utf8');

    runGit(dir, ['add', 'genesis.json', 'peers.json', 'blocks/000000.json', 'chain.jsonl']);
    runGit(dir, ['commit', '-m', `block 0: GENESIS ${id} ${genesisBlock.block_sha384.slice(0, 16)}`]);

    return { manifest: genesisManifest, genesisBlock, gitCommit: runGit(dir, ['rev-parse', 'HEAD']) };
  }

  _buildSignedBlock({ chainId, height, prevSha384, recordType, refId, payloadSha384, meta }) {
    const keys = this.getNodeKeys();
    const block = {
      schema: 'superstack:coop-mini-webchain:v1',
      chain_id: chainId,
      height,
      timestamp_utc: nowUtcIso(),
      prev_sha384: prevSha384,
      record_type: String(recordType || 'ANCHOR').trim().toUpperCase().slice(0, 48),
      ref_id: String(refId || '').trim().slice(0, 96),
      payload_sha384: payloadSha384,
      meta: meta && typeof meta === 'object' ? meta : {},
      key_id: keys.keyId
    };
    block.block_sha384 = sha384Hex(canonicalBlockPayload(block));
    block.ed25519_sig = crypto.sign(null, Buffer.from(block.block_sha384, 'utf8'), keys.privateKey).toString('hex');
    const pq = trySignMlDsa65(block.block_sha384, this.keyDir);
    if (pq) {
      block.mldsa65_sig = pq.signature_base64;
      block.mldsa65_pubkey_sha384 = pq.public_key_sha384;
    }
    return block;
  }

  readBlocks(chainId) {
    const logFile = path.join(this.chainPath(chainId), 'chain.jsonl');
    if (!fs.existsSync(logFile)) throw new Error(`Mini WebChain '${chainId}' not found`);
    return fs.readFileSync(logFile, 'utf8')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => JSON.parse(l));
  }

  appendBlock(chainId, { recordType, refId, payloadSha384, meta = {}, extraGitFiles = [] }) {
    const id = sanitizeChainId(chainId);
    const dir = this.chainPath(id);
    const blocks = this.readBlocks(id);
    const prev = blocks[blocks.length - 1];
    const cleanHash = String(payloadSha384 || '').trim().toLowerCase();
    if (!/^[a-f0-9]{96}$/.test(cleanHash)) {
      throw new Error('payloadSha384 must be a 96-character SHA-384 hex digest');
    }
    const block = this._buildSignedBlock({
      chainId: id,
      height: prev.height + 1,
      prevSha384: prev.block_sha384,
      recordType,
      refId,
      payloadSha384: cleanHash,
      meta
    });
    const blockFile = `blocks/${String(block.height).padStart(6, '0')}.json`;
    fs.writeFileSync(path.join(dir, blockFile), `${JSON.stringify(block, null, 2)}\n`, 'utf8');
    fs.appendFileSync(path.join(dir, 'chain.jsonl'), `${JSON.stringify(block)}\n`, 'utf8');

    const toStage = [blockFile, 'chain.jsonl', ...extraGitFiles];
    runGit(dir, ['add', ...toStage]);
    runGit(dir, ['commit', '-m', `block ${block.height}: ${block.record_type} ${block.ref_id} ${block.block_sha384.slice(0, 16)}`]);
    return { ...block, git_commit: runGit(dir, ['rev-parse', 'HEAD']) };
  }

  registerPeer(chainId, { peerId, label = '', publicKeyPem, role = 'mirror' }) {
    const id = sanitizeChainId(chainId);
    const dir = this.chainPath(id);
    const peersFile = path.join(dir, 'peers.json');
    const peers = JSON.parse(fs.readFileSync(peersFile, 'utf8'));
    if (peers.some((p) => p.peer_id === peerId)) {
      throw new Error(`Peer '${peerId}' already registered on '${id}'`);
    }
    const cleanPem = String(publicKeyPem || '').trim();
    const keyId = sha384Hex(cleanPem).slice(0, 16);
    const entry = {
      peer_id: String(peerId).trim().slice(0, 64),
      label: String(label).trim().slice(0, 80),
      role,
      key_id: keyId,
      public_key_pem: cleanPem,
      joined_at_utc: nowUtcIso()
    };
    peers.push(entry);
    fs.writeFileSync(peersFile, `${JSON.stringify(peers, null, 2)}\n`, 'utf8');
    const block = this.appendBlock(id, {
      recordType: 'PEER_JOINED',
      refId: entry.peer_id,
      payloadSha384: sha384Hex(JSON.stringify(entry)),
      meta: { peer_id: entry.peer_id, role: entry.role, key_id: entry.key_id },
      extraGitFiles: ['peers.json']
    });
    return { peer: entry, block };
  }

  /**
   * Encrypts a verified payload with a fresh AES-256-GCM key and pins the ciphertext
   * into the co-op blob pool. Returns the one-time encryption key to the caller so
   * mirroring peers can store & prove availability without ever reading plaintext PII.
   */
  pinEncryptedBlob(chainId, { refId, plaintext, contentType = 'application/octet-stream' }) {
    const id = sanitizeChainId(chainId);
    const dir = this.chainPath(id);
    const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext ?? ''), 'utf8');
    const plaintextSha384 = sha384Hex(plainBuf);

    const dek = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
    const enc = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
    const tag = cipher.getAuthTag();

    // Envelope layout: [12-byte IV][16-byte GCM tag][ciphertext]
    const envelope = Buffer.concat([iv, tag, enc]);
    const ciphertextSha384 = sha384Hex(envelope);
    const blobRel = `blobs/${ciphertextSha384}.enc`;
    fs.writeFileSync(path.join(dir, blobRel), envelope);

    const block = this.appendBlock(id, {
      recordType: 'BLOB_PINNED',
      refId: refId || `blob_${ciphertextSha384.slice(0, 12)}`,
      payloadSha384: ciphertextSha384,
      meta: {
        cipher: 'AES-256-GCM',
        ciphertext_sha384: ciphertextSha384,
        plaintext_sha384: plaintextSha384,
        size_bytes: envelope.length,
        content_type: contentType
      },
      extraGitFiles: [blobRel]
    });

    return {
      block,
      blob_path: blobRel,
      ciphertext_sha384: ciphertextSha384,
      plaintext_sha384: plaintextSha384,
      dek_hex: dek.toString('hex')
    };
  }

  decryptPinnedBlob(chainId, { ciphertextSha384, dekHex }) {
    const id = sanitizeChainId(chainId);
    const blobPath = path.join(this.chainPath(id), 'blobs', `${ciphertextSha384}.enc`);
    const envelope = fs.readFileSync(blobPath);
    if (sha384Hex(envelope) !== ciphertextSha384) {
      throw new Error('Blob integrity check failed: SHA-384 mismatch');
    }
    const iv = envelope.subarray(0, 12);
    const tag = envelope.subarray(12, 28);
    const enc = envelope.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(dekHex, 'hex'), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
  }

  recordAvailabilityProof(chainId, { peerId, ciphertextSha384, peerPrivateKey }) {
    const id = sanitizeChainId(chainId);
    const dir = this.chainPath(id);
    const blobPath = path.join(dir, 'blobs', `${ciphertextSha384}.enc`);
    if (!fs.existsSync(blobPath)) throw new Error('Blob not present on this peer');
    const actualHash = sha384Hex(fs.readFileSync(blobPath));
    if (actualHash !== ciphertextSha384) throw new Error('Local blob failed SHA-384 check');

    const ts = nowUtcIso();
    const challenge = `AVAIL|${id}|${peerId}|${ciphertextSha384}|${ts}`;
    const peerSig = crypto.sign(null, Buffer.from(challenge, 'utf8'), peerPrivateKey).toString('hex');

    return this.appendBlock(id, {
      recordType: 'PEER_AVAILABILITY',
      refId: `${peerId}:${ciphertextSha384.slice(0, 12)}`,
      payloadSha384: ciphertextSha384,
      meta: { peer_id: peerId, verified_at_utc: ts, challenge, peer_ed25519_sig: peerSig }
    });
  }

  verifyMiniChain(chainId) {
    const id = sanitizeChainId(chainId);
    const dir = this.chainPath(id);
    const blocks = this.readBlocks(id);
    const peers = JSON.parse(fs.readFileSync(path.join(dir, 'peers.json'), 'utf8'));
    const peerByKeyId = new Map(peers.map((p) => [p.key_id, p]));
    const peerById = new Map(peers.map((p) => [p.peer_id, p]));

    let expectedPrev = '0'.repeat(96);
    let pinnedBlobsVerified = 0;
    let availabilityProofsVerified = 0;

    for (let i = 0; i < blocks.length; i++) {
      const b = blocks[i];
      if (b.height !== i) return { valid: false, failed_height: i, reason: 'height_mismatch' };
      if (b.prev_sha384 !== expectedPrev) return { valid: false, failed_height: i, reason: 'prev_sha384_mismatch' };
      const recomputed = sha384Hex(canonicalBlockPayload(b));
      if (recomputed !== b.block_sha384) return { valid: false, failed_height: i, reason: 'block_sha384_mismatch' };

      const signer = peerByKeyId.get(b.key_id);
      if (signer) {
        const okSig = crypto.verify(
          null,
          Buffer.from(b.block_sha384, 'utf8'),
          crypto.createPublicKey(signer.public_key_pem),
          Buffer.from(String(b.ed25519_sig || ''), 'hex')
        );
        if (!okSig) return { valid: false, failed_height: i, reason: 'ed25519_sig_invalid' };
      }

      if (b.record_type === 'BLOB_PINNED' && b.meta?.ciphertext_sha384) {
        const blobPath = path.join(dir, 'blobs', `${b.meta.ciphertext_sha384}.enc`);
        if (!fs.existsSync(blobPath)) return { valid: false, failed_height: i, reason: 'pinned_blob_missing' };
        if (sha384Hex(fs.readFileSync(blobPath)) !== b.meta.ciphertext_sha384) {
          return { valid: false, failed_height: i, reason: 'pinned_blob_corrupted' };
        }
        pinnedBlobsVerified += 1;
      }

      if (b.record_type === 'PEER_AVAILABILITY' && b.meta?.peer_id) {
        const peer = peerById.get(b.meta.peer_id);
        if (!peer) return { valid: false, failed_height: i, reason: 'unknown_availability_peer' };
        const okPeerSig = crypto.verify(
          null,
          Buffer.from(String(b.meta.challenge || ''), 'utf8'),
          crypto.createPublicKey(peer.public_key_pem),
          Buffer.from(String(b.meta.peer_ed25519_sig || ''), 'hex')
        );
        if (!okPeerSig) return { valid: false, failed_height: i, reason: 'peer_availability_sig_invalid' };
        availabilityProofsVerified += 1;
      }

      expectedPrev = b.block_sha384;
    }

    return {
      valid: blocks.length > 0,
      chain_id: id,
      verified_blocks: blocks.length,
      registered_peers: peers.length,
      pinned_blobs_verified: pinnedBlobsVerified,
      availability_proofs_verified: availabilityProofsVerified
    };
  }
}
