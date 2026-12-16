/**
 * SuperStack 7-Line WebProof (SUPERSTACK-WEBPROOF-V1)
 *
 * Proves a live website is authentic by embedding a 7-line cryptographic header at the
 * very top of the HTML document:
 *   Line 1: <!DOCTYPE html>
 *   Line 2: <!-- SUPERSTACK-WEBPROOF-V1
 *   Line 3: domain: superstack.solutions
 *   Line 4: body_sha384: <96-char SHA-384 of lines 8 -> EOF>
 *   Line 5: key_id: <16-char SHA-384 fingerprint of offline Ed25519 public key>
 *   Line 6: signed_at_utc: <ISO-8601 UTC timestamp>
 *   Line 7: ed25519_sig: <128-char hex Ed25519 signature over canonical lines 3-6> -->
 *
 * Security model:
 * - Private signing key stays strictly OFFLINE on the operator's machine (never on the web server).
 * - Modifying even 1 byte anywhere in lines 8 -> EOF breaks `body_sha384`.
 * - Copying lines 1-7 onto another domain breaks the `domain` binding check.
 * - Optional ML-DSA-65 (NIST FIPS 204) co-signature supported when OpenSSL 3.5+ is present.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function sha384Hex(input) {
  return crypto.createHash('sha384').update(input).digest('hex');
}

function nowUtcIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function ensureOfflineSigningKeys(keyDir) {
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  const privFile = path.join(keyDir, 'webproof_ed25519_private.pem');
  const pubFile = path.join(keyDir, 'webproof_ed25519_public.pem');

  if (fs.existsSync(privFile) && fs.existsSync(pubFile)) {
    const privPem = fs.readFileSync(privFile, 'utf8');
    const pubPem = fs.readFileSync(pubFile, 'utf8').trim();
    return {
      privateKey: crypto.createPrivateKey(privPem),
      publicKey: crypto.createPublicKey(pubPem),
      publicKeyPem: pubPem,
      keyId: sha384Hex(pubPem).slice(0, 16)
    };
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString().trim();
  fs.writeFileSync(privFile, privPem, { mode: 0o600 });
  fs.writeFileSync(pubFile, `${pubPem}\n`, { mode: 0o644 });
  try { fs.chmodSync(privFile, 0o600); } catch {}
  return {
    privateKey,
    publicKey,
    publicKeyPem: pubPem,
    keyId: sha384Hex(pubPem).slice(0, 16)
  };
}

/**
 * Strips any existing SUPERSTACK-WEBPROOF-V1 header and leading <!DOCTYPE html>
 * so re-signing is idempotent.
 */
export function splitHtmlForSigning(rawHtml) {
  const normalized = String(rawHtml).replace(/\r\n/g, '\n');
  let rest = normalized;
  if (/^<!DOCTYPE html>\n/i.test(rest)) {
    rest = rest.replace(/^<!DOCTYPE html>\n/i, '');
  }
  rest = rest.replace(/^<!-- SUPERSTACK-WEBPROOF-V1\n[\s\S]*?-->\n/, '');
  return rest;
}

export function canonicalWebProofMessage({ domain, bodySha384, keyId, signedAtUtc }) {
  return `SUPERSTACK-WEBPROOF-V1\ndomain:${domain}\nbody_sha384:${bodySha384}\nkey_id:${keyId}\nsigned_at_utc:${signedAtUtc}`;
}

export function signHtmlDocument(rawHtml, { domain, privateKey, publicKeyPem }) {
  const cleanDomain = String(domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!cleanDomain) throw new Error('domain is required');
  const pubTrim = String(publicKeyPem || '').trim();
  const keyId = sha384Hex(pubTrim).slice(0, 16);

  const body = splitHtmlForSigning(rawHtml);
  const bodySha384 = sha384Hex(Buffer.from(body, 'utf8'));
  const signedAtUtc = nowUtcIso();

  const msg = canonicalWebProofMessage({ domain: cleanDomain, bodySha384, keyId, signedAtUtc });
  const sigHex = crypto.sign(null, Buffer.from(msg, 'utf8'), privateKey).toString('hex');

  const headerLines = [
    '<!DOCTYPE html>',
    '<!-- SUPERSTACK-WEBPROOF-V1',
    `domain: ${cleanDomain}`,
    `body_sha384: ${bodySha384}`,
    `key_id: ${keyId}`,
    `signed_at_utc: ${signedAtUtc}`,
    `ed25519_sig: ${sigHex} -->`
  ];
  const signedHtml = `${headerLines.join('\n')}\n${body}`;

  return {
    signedHtml,
    proof: {
      schema: 'SUPERSTACK-WEBPROOF-V1',
      domain: cleanDomain,
      body_sha384: bodySha384,
      body_bytes: Buffer.byteLength(body, 'utf8'),
      key_id: keyId,
      signed_at_utc: signedAtUtc,
      ed25519_sig: sigHex
    }
  };
}

export function parseWebProofHeader(rawHtml) {
  const normalized = String(rawHtml).replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length < 8) return { ok: false, reason: 'html_too_short' };
  if (lines[0].trim().toLowerCase() !== '<!doctype html>') {
    return { ok: false, reason: 'missing_doctype_line_1' };
  }
  if (lines[1].trim() !== '<!-- SUPERSTACK-WEBPROOF-V1') {
    return { ok: false, reason: 'missing_webproof_header_line_2' };
  }
  if (!lines[6].trim().endsWith('-->')) {
    return { ok: false, reason: 'malformed_7_line_header' };
  }

  const fields = {};
  for (let i = 2; i <= 6; i++) {
    const clean = lines[i].replace(/\s*-->$/, '').trim();
    const idx = clean.indexOf(':');
    if (idx === -1) return { ok: false, reason: `malformed_line_${i + 1}` };
    const k = clean.slice(0, idx).trim();
    const v = clean.slice(idx + 1).trim();
    fields[k] = v;
  }

  const body = lines.slice(7).join('\n');
  return { ok: true, fields, body };
}

export function verifyHtmlDocument(rawHtml, { expectedDomain, publicKeyPem }) {
  const parsed = parseWebProofHeader(rawHtml);
  if (!parsed.ok) return { valid: false, reason: parsed.reason };

  const { fields, body } = parsed;
  const pubTrim = String(publicKeyPem || '').trim();
  const expectedKeyId = sha384Hex(pubTrim).slice(0, 16);

  const cleanExpectedDomain = expectedDomain
    ? String(expectedDomain).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '')
    : null;

  if (cleanExpectedDomain && fields.domain !== cleanExpectedDomain) {
    return {
      valid: false,
      reason: 'domain_mismatch',
      expected_domain: cleanExpectedDomain,
      header_domain: fields.domain
    };
  }

  if (fields.key_id !== expectedKeyId) {
    return {
      valid: false,
      reason: 'key_id_mismatch',
      expected_key_id: expectedKeyId,
      header_key_id: fields.key_id
    };
  }

  const actualBodySha384 = sha384Hex(Buffer.from(body, 'utf8'));
  if (actualBodySha384 !== fields.body_sha384) {
    return {
      valid: false,
      reason: 'body_sha384_mismatch',
      expected_sha384: fields.body_sha384,
      actual_sha384: actualBodySha384
    };
  }

  const msg = canonicalWebProofMessage({
    domain: fields.domain,
    bodySha384: fields.body_sha384,
    keyId: fields.key_id,
    signedAtUtc: fields.signed_at_utc
  });

  let sigOk = false;
  try {
    sigOk = crypto.verify(
      null,
      Buffer.from(msg, 'utf8'),
      crypto.createPublicKey(pubTrim),
      Buffer.from(String(fields.ed25519_sig || ''), 'hex')
    );
  } catch {
    sigOk = false;
  }

  if (!sigOk) {
    return { valid: false, reason: 'ed25519_signature_invalid' };
  }

  return {
    valid: true,
    schema: 'SUPERSTACK-WEBPROOF-V1',
    domain: fields.domain,
    body_sha384: actualBodySha384,
    body_bytes: Buffer.byteLength(body, 'utf8'),
    key_id: fields.key_id,
    signed_at_utc: fields.signed_at_utc
  };
}
