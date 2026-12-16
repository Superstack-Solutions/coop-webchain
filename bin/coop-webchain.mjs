#!/usr/bin/env node
/**
 * SuperStack Co-op Mini WebChain & 7-Line WebProof CLI
 * Usage:
 *   coop-webchain init <chain-id> [name]
 *   coop-webchain pin <chain-id> <file-path>
 *   coop-webchain verify <chain-id>
 *   coop-webchain list
 *   coop-webchain sign-site <html-file> <domain> [--key-dir <dir>]
 *   coop-webchain verify-site <url-or-file> [--pubkey <pem-path>] [--domain <domain>]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CoopWebChainStore } from '../src/coop_webchain.mjs';
import { ensureOfflineSigningKeys, signHtmlDocument, verifyHtmlDocument } from '../src/webproof.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = process.env.COOP_WEBCHAIN_DATA || path.resolve('./data/webchains');
const KEY_DIR = process.env.COOP_WEBCHAIN_KEYS || path.resolve('./keys');
const DEFAULT_PUBKEY = path.resolve(__dirname, '../trust/superstack_webproof_public.pem');

function getFlag(args, name) {
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : null;
}

const [cmd, ...args] = process.argv.slice(2);

try {
  if (cmd === 'sign-site') {
    const htmlFile = args[0];
    const domain = args[1];
    if (!htmlFile || !domain) throw new Error('Usage: coop-webchain sign-site <html-file> <domain> [--key-dir <dir>]');
    const keyDir = getFlag(args, '--key-dir') || KEY_DIR;
    const keys = ensureOfflineSigningKeys(keyDir);
    const raw = fs.readFileSync(htmlFile, 'utf8');
    const { signedHtml, proof } = signHtmlDocument(raw, {
      domain,
      privateKey: keys.privateKey,
      publicKeyPem: keys.publicKeyPem
    });
    fs.writeFileSync(htmlFile, signedHtml, 'utf8');
    console.log(JSON.stringify({ ok: true, file: path.resolve(htmlFile), proof }, null, 2));
  } else if (cmd === 'verify-site') {
    const target = args[0];
    if (!target) throw new Error('Usage: coop-webchain verify-site <url-or-file> [--pubkey <pem-path>] [--domain <domain>]');
    const pubPath = getFlag(args, '--pubkey') || DEFAULT_PUBKEY;
    if (!fs.existsSync(pubPath)) throw new Error(`Public key not found at ${pubPath}`);
    const publicKeyPem = fs.readFileSync(pubPath, 'utf8');

    let rawHtml;
    let expectedDomain = getFlag(args, '--domain');
    if (/^https?:\/\//i.test(target)) {
      const u = new URL(target);
      if (!expectedDomain) expectedDomain = u.hostname;
      const resp = await fetch(target, { headers: { 'Cache-Control': 'no-cache' } });
      if (!resp.ok) throw new Error(`HTTP ${resp.status} fetching ${target}`);
      rawHtml = await resp.text();
    } else {
      rawHtml = fs.readFileSync(target, 'utf8');
    }

    const res = verifyHtmlDocument(rawHtml, { expectedDomain, publicKeyPem });
    if (res.valid) {
      console.log('✓ SUPERSTACK-WEBPROOF-V1 (lines 1–7) VERIFIED');
      console.log(`  Domain:        ${res.domain}`);
      console.log(`  Body SHA-384:  ${res.body_sha384}`);
      console.log(`  Body Size:     ${res.body_bytes.toLocaleString()} bytes (lines 8 → EOF)`);
      console.log(`  Key ID:        ${res.key_id}`);
      console.log(`  Signed At UTC: ${res.signed_at_utc}`);
      console.log('RESULT: VERIFIED REAL WEBSITE');
    } else {
      console.error(`✗ VERIFICATION FAILED: ${res.reason}`);
      console.error(JSON.stringify(res, null, 2));
      console.error('RESULT: UNVERIFIED / TAMPERED WEBSITE');
      process.exit(1);
    }
  } else if (cmd === 'init') {
    const store = new CoopWebChainStore({ dataDir: DATA_DIR, keyDir: KEY_DIR });
    const [chainId, ...nameParts] = args;
    if (!chainId) throw new Error('Usage: coop-webchain init <chain-id> [name]');
    const res = store.createMiniChain({ chainId, name: nameParts.join(' ') || chainId });
    console.log(JSON.stringify({ ok: true, chain_id: res.manifest.chain_id, git_commit: res.gitCommit, tip: res.genesisBlock.block_sha384 }, null, 2));
  } else if (cmd === 'pin') {
    const store = new CoopWebChainStore({ dataDir: DATA_DIR, keyDir: KEY_DIR });
    const [chainId, filePath] = args;
    if (!chainId || !filePath) throw new Error('Usage: coop-webchain pin <chain-id> <file-path>');
    const buf = fs.readFileSync(filePath);
    const res = store.pinEncryptedBlob(chainId, { refId: path.basename(filePath), plaintext: buf });
    console.log(JSON.stringify({
      ok: true,
      height: res.block.height,
      ciphertext_sha384: res.ciphertext_sha384,
      plaintext_sha384: res.plaintext_sha384,
      dek_hex_save_offline: res.dek_hex
    }, null, 2));
  } else if (cmd === 'verify') {
    const store = new CoopWebChainStore({ dataDir: DATA_DIR, keyDir: KEY_DIR });
    const [chainId] = args;
    if (!chainId) throw new Error('Usage: coop-webchain verify <chain-id>');
    const res = store.verifyMiniChain(chainId);
    console.log(JSON.stringify(res, null, 2));
    if (!res.valid) process.exit(1);
  } else if (cmd === 'list') {
    const store = new CoopWebChainStore({ dataDir: DATA_DIR, keyDir: KEY_DIR });
    console.log(JSON.stringify(store.listMiniChains(), null, 2));
  } else {
    console.log('Usage: coop-webchain <init|pin|verify|list|sign-site|verify-site> ...');
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
