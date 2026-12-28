#!/usr/bin/env node
// Signs release DMGs for News Monitor's update check (see docs/RELEASE-SIGNING.md).
//
//   security find-generic-password -a "$USER" -s news-monitor-update-signing-key -w | node scripts/sign-release.js release/*.dmg
//   security find-generic-password -a "$USER" -s news-monitor-update-signing-key -w | node scripts/sign-release.js --public-key
//
// The private key comes in on stdin only (base64 PKCS#8 DER, as stored in the Keychain, or PEM), so it is
// never a file in this repo or an argument other programs can see. Each DMG gets a `<name>.dmg.sig`
// next to it; upload both to the GitHub release. The version signed is package.json's.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

/** Same message as src/main/updateVerify.ts. Keep the two in step. */
function updateMessage(version, fileName, sha256Hex) {
  return Buffer.from(`news-monitor-update-v1\n${version}\n${fileName}\n${sha256Hex}\n`, 'utf8');
}

/** Same rule as src/main/updateVerify.ts. */
const dmgName = (version, arch) => `News-Monitor-${version}-${arch === 'arm64' ? 'arm64' : 'x64'}.dmg`;

/**
 * Refuse unless every file is one of this version's two DMGs (NM-A07). The signature vouches for
 * package.json's version, so signing a DMG left over in release/ from an older build would let it pass
 * as the new release.
 */
function checkNames(files, version) {
  const expected = ['arm64', 'x64'].map((a) => dmgName(version, a));
  const wrong = files.map((f) => path.basename(f)).filter((n) => !expected.includes(n));
  if (wrong.length) throw new Error(`Not a DMG of version ${version}: ${wrong.join(', ')}. Nothing was signed. Empty release/ and build again.`);
}

function privateKeyFrom(text) {
  const t = text.trim();
  if (!t) throw new Error('No private key on stdin.');
  const key = t.startsWith('-----BEGIN')
    ? crypto.createPrivateKey(t)
    : crypto.createPrivateKey({ key: Buffer.from(t, 'base64'), format: 'der', type: 'pkcs8' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('The release key must be Ed25519.');
  return key;
}

const publicPem = (privateKey) => crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString().trim();

/** The public key compiled into the app (src/main/updateKey.ts), or ''. */
function embeddedPublicKey() {
  const src = fs.readFileSync(path.join(ROOT, 'src', 'main', 'updateKey.ts'), 'utf8');
  const m = src.match(/UPDATE_PUBLIC_KEY\s*=\s*(['`"])([\s\S]*?)\1/);
  return m ? m[2].replace(/\\n/g, '\n').trim() : '';
}

function signFile(file, version, privateKey) {
  const bytes = fs.readFileSync(file);
  const sha = crypto.createHash('sha256').update(bytes).digest('hex');
  return crypto.sign(null, updateMessage(version, path.basename(file), sha), privateKey).toString('base64');
}

function main(argv, stdinText) {
  const privateKey = privateKeyFrom(stdinText);
  if (argv[0] === '--public-key') {
    console.log(publicPem(privateKey));
    return 0;
  }
  const files = argv.filter((a) => a.endsWith('.dmg'));
  if (!files.length) throw new Error('Usage: ... | node scripts/sign-release.js release/*.dmg');
  const version = require(path.join(ROOT, 'package.json')).version;
  checkNames(files, version);
  const embedded = embeddedPublicKey();
  if (!embedded) throw new Error('src/main/updateKey.ts has no public key yet. Paste the output of --public-key there first.');
  if (embedded !== publicPem(privateKey)) throw new Error('This private key does not match the public key in src/main/updateKey.ts.');
  for (const file of files) {
    fs.writeFileSync(file + '.sig', signFile(file, version, privateKey) + '\n');
    console.log(`Signed ${path.basename(file)} for version ${version}`);
  }
  return 0;
}

module.exports = { main, checkNames, dmgName, updateMessage, privateKeyFrom, publicPem, signFile, embeddedPublicKey };

if (require.main === module) {
  if (process.stdin.isTTY) {
    console.error('Pipe the private key in from the Keychain; see docs/RELEASE-SIGNING.md.');
    process.exit(1);
  }
  // Read stdin as a stream: a synchronous read fails with EAGAIN while the Keychain prompt is still
  // waiting for the user to click Allow.
  const chunks = [];
  process.stdin.on('data', (c) => chunks.push(c));
  process.stdin.on('end', () => {
    try {
      process.exit(main(process.argv.slice(2), Buffer.concat(chunks).toString('utf8')));
    } catch (err) {
      console.error(err.message);
      process.exit(1);
    }
  });
}
