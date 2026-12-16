import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ensureOfflineSigningKeys, signHtmlDocument, verifyHtmlDocument } from '../src/webproof.mjs';

test('7-Line WebProof: sign, verify, catch 1-byte tamper, and catch spoofed domain', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'webproof-test-'));
  try {
    const keys = ensureOfflineSigningKeys(path.join(tmp, 'offline-keys'));
    const sampleHtml = '<!DOCTYPE html>\n<html lang="en">\n<body><h1>SuperStack Solutions</h1></body>\n</html>\n';

    // 1. Sign document (stamps lines 1-7)
    const { signedHtml, proof } = signHtmlDocument(sampleHtml, {
      domain: 'superstack.solutions',
      privateKey: keys.privateKey,
      publicKeyPem: keys.publicKeyPem
    });

    const lines = signedHtml.split('\n');
    assert.equal(lines[0], '<!DOCTYPE html>');
    assert.equal(lines[1], '<!-- SUPERSTACK-WEBPROOF-V1');
    assert.equal(lines[2], 'domain: superstack.solutions');
    assert.ok(lines[6].endsWith('-->'));
    assert.equal(lines[7], '<html lang="en">');

    // 2. Verify authentic page
    const ok = verifyHtmlDocument(signedHtml, {
      expectedDomain: 'superstack.solutions',
      publicKeyPem: keys.publicKeyPem
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.body_sha384, proof.body_sha384);

    // 3. Re-signing is idempotent (keeps body_sha384 identical)
    const re = signHtmlDocument(signedHtml, {
      domain: 'superstack.solutions',
      privateKey: keys.privateKey,
      publicKeyPem: keys.publicKeyPem
    });
    assert.equal(re.proof.body_sha384, proof.body_sha384);

    // 4. Tampering with 1 byte anywhere in the body fails immediately
    const tampered = signedHtml.replace('SuperStack Solutions', 'SuperStack Solut1ons');
    const badBody = verifyHtmlDocument(tampered, {
      expectedDomain: 'superstack.solutions',
      publicKeyPem: keys.publicKeyPem
    });
    assert.equal(badBody.valid, false);
    assert.equal(badBody.reason, 'body_sha384_mismatch');

    // 5. Copying lines 1-7 onto a spoofed domain fails immediately
    const badDomain = verifyHtmlDocument(signedHtml, {
      expectedDomain: 'evil-phishing-site.com',
      publicKeyPem: keys.publicKeyPem
    });
    assert.equal(badDomain.valid, false);
    assert.equal(badDomain.reason, 'domain_mismatch');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
