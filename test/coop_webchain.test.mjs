import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { CoopWebChainStore } from '../src/coop_webchain.mjs';

test('Co-op Mini WebChain: create, peer join, encrypted blob pin, availability proof, and tamper detection', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'coop-wc-test-'));
  try {
    const store = new CoopWebChainStore({
      dataDir: path.join(tmp, 'chains'),
      keyDir: path.join(tmp, 'keys')
    });

    // 1. Create mini webchain
    const created = store.createMiniChain({
      chainId: 'tx-notary-coop-01',
      name: 'Texas Notary Co-op Archive #1',
      topic: 'ron-ejournal-availability',
      quorum: 2
    });
    assert.equal(created.genesisBlock.height, 0);
    assert.equal(created.genesisBlock.record_type, 'GENESIS');

    // 2. Register a second co-op mirror peer
    const peerKeys = crypto.generateKeyPairSync('ed25519');
    const peerPubPem = peerKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const joined = store.registerPeer('tx-notary-coop-01', {
      peerId: 'peer-lubbock-02',
      label: 'Lubbock Mirror Node',
      publicKeyPem: peerPubPem
    });
    assert.equal(joined.block.height, 1);

    // 3. Pin an encrypted verified document blob (zero plaintext stored on chain)
    const secretPayload = Buffer.from('Verified notarized affidavit exhibit #42 — confidential PII', 'utf8');
    const pinned = store.pinEncryptedBlob('tx-notary-coop-01', {
      refId: 'affidavit-042.pdf',
      plaintext: secretPayload,
      contentType: 'application/pdf'
    });
    assert.equal(pinned.block.height, 2);

    // Confirm on-disk blob is ciphertext (does not contain plaintext)
    const diskBytes = fs.readFileSync(path.join(tmp, 'chains', 'tx-notary-coop-01', pinned.blob_path));
    assert.equal(diskBytes.includes('confidential PII'), false);

    // Confirm authorized holder can decrypt with DEK
    const decrypted = store.decryptPinnedBlob('tx-notary-coop-01', {
      ciphertextSha384: pinned.ciphertext_sha384,
      dekHex: pinned.dek_hex
    });
    assert.deepEqual(decrypted, secretPayload);

    // 4. Peer signs a cryptographic Proof-of-Availability for the pinned ciphertext
    const proof = store.recordAvailabilityProof('tx-notary-coop-01', {
      peerId: 'peer-lubbock-02',
      ciphertextSha384: pinned.ciphertext_sha384,
      peerPrivateKey: peerKeys.privateKey
    });
    assert.equal(proof.height, 3);

    // 5. Full verification passes
    const report = store.verifyMiniChain('tx-notary-coop-01');
    assert.equal(report.valid, true);
    assert.equal(report.verified_blocks, 4);
    assert.equal(report.registered_peers, 2);
    assert.equal(report.pinned_blobs_verified, 1);
    assert.equal(report.availability_proofs_verified, 1);

    // 6. Tampering with a single byte of the pinned blob is immediately caught
    const blobFullPath = path.join(tmp, 'chains', 'tx-notary-coop-01', pinned.blob_path);
    const tampered = Buffer.from(diskBytes);
    tampered[tampered.length - 1] ^= 0xff;
    fs.writeFileSync(blobFullPath, tampered);

    const badReport = store.verifyMiniChain('tx-notary-coop-01');
    assert.equal(badReport.valid, false);
    assert.equal(badReport.reason, 'pinned_blob_corrupted');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
