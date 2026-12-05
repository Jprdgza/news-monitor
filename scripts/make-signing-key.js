#!/usr/bin/env node
// Make the release signing key and put it straight into the login Keychain (one-time setup, see
// docs/RELEASE-SIGNING.md). The private key never reaches the screen, the clipboard, a file or a
// command-line argument (which any program can read with `ps`): it goes to `security -i` on stdin.
// Prints only the public key, which goes into src/main/updateKey.ts.
//
//   node scripts/make-signing-key.js [--name <keychain item name>]
//
// Use a throwaway --name to try it out, then delete that item with
// `security delete-generic-password -a "$USER" -s <name>`.
const crypto = require('node:crypto');
const os = require('node:os');
const { spawnSync } = require('node:child_process');

const i = process.argv.indexOf('--name');
const name = i > 0 ? process.argv[i + 1] : 'news-monitor-update-signing-key';
if (!name || !/^[A-Za-z0-9._-]+$/.test(name)) {
  console.error('Use --name with letters, digits, dot, dash or underscore only.');
  process.exit(1);
}
const account = os.userInfo().username;
if (!/^[A-Za-z0-9._-]+$/.test(account)) {
  console.error('Unexpected user name; add the key by hand.');
  process.exit(1);
}

// Never overwrite a key: releases signed with it would stop verifying. (No -w, so nothing is read.)
const exists = spawnSync('security', ['find-generic-password', '-a', account, '-s', name], { stdio: 'ignore' });
if (exists.status === 0) {
  console.error(`A Keychain item named "${name}" already exists. Not touching it.`);
  process.exit(1);
}

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
let secret = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
// `-T ""`: no program is trusted, so every later read of the key shows a Keychain prompt.
const r = spawnSync('security', ['-i'], {
  input: `add-generic-password -a ${account} -s ${name} -T "" -w ${secret}\n`,
  encoding: 'utf8',
});
const scrub = (t) => String(t || '').split(secret).join('<private key>');
const out = scrub(r.stdout) + scrub(r.stderr);
secret = '';

const added = spawnSync('security', ['find-generic-password', '-a', account, '-s', name], { stdio: 'ignore' }).status === 0;
if (r.status !== 0 || !added || /error|usage/i.test(out)) {
  console.error(`Could not add the key to the Keychain.\n${out.trim()}`);
  process.exit(1);
}
console.log(`Added "${name}" to your login Keychain. Back it up (see the docs). Public key for src/main/updateKey.ts:\n`);
console.log(publicKey.export({ type: 'spki', format: 'pem' }).trim());
