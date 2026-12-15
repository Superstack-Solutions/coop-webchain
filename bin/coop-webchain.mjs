#!/usr/bin/env node
/**
 * SuperStack Co-op Mini WebChain CLI
 * Usage:
 *   coop-webchain init <chain-id> [name]
 *   coop-webchain pin <chain-id> <file-path>
 *   coop-webchain verify <chain-id>
 *   coop-webchain list
 */
import fs from 'node:fs';
import path from 'node:path';
import { CoopWebChainStore } from '../src/coop_webchain.mjs';

const DATA_DIR = process.env.COOP_WEBCHAIN_DATA || path.resolve('./data/webchains');
const KEY_DIR = process.env.COOP_WEBCHAIN_KEYS || path.resolve('./keys');

const store = new CoopWebChainStore({ dataDir: DATA_DIR, keyDir: KEY_DIR });
const [cmd, ...args] = process.argv.slice(2);

try {
  if (cmd === 'init') {
    const [chainId, ...nameParts] = args;
    if (!chainId) throw new Error('Usage: coop-webchain init <chain-id> [name]');
    const res = store.createMiniChain({ chainId, name: nameParts.join(' ') || chainId });
    console.log(JSON.stringify({ ok: true, chain_id: res.manifest.chain_id, git_commit: res.gitCommit, tip: res.genesisBlock.block_sha384 }, null, 2));
  } else if (cmd === 'pin') {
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
    const [chainId] = args;
    if (!chainId) throw new Error('Usage: coop-webchain verify <chain-id>');
    const res = store.verifyMiniChain(chainId);
    console.log(JSON.stringify(res, null, 2));
    if (!res.valid) process.exit(1);
  } else if (cmd === 'list') {
    console.log(JSON.stringify(store.listMiniChains(), null, 2));
  } else {
    console.log('Usage: coop-webchain <init|pin|verify|list> ...');
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
