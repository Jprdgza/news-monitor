// electron-builder `beforePack` hook: writes which signature this build will carry into the app
// (dist/main/signingPin.js), so an installed copy can check at launch that it is still signed with the
// same certificate (NM-A08). The hash comes from the certificate sign-local.js is about to use; it is
// never typed in by hand, because a wrong one would lock everyone out of the app. Without a
// certificate the build is ad hoc and the pin stays empty.
const fs = require('fs');
const path = require('path');
const { identity } = require('./sign-local');

const FILE = path.join(__dirname, '..', 'dist', 'main', 'signingPin.js');

function pinSource(identifier, certificate) {
  if (certificate && !/^[0-9A-F]{40}$/i.test(certificate)) throw new Error('pin-signing: unexpected certificate hash');
  const pin = { identifier, certificate: certificate || '' };
  return `"use strict";\n// Written by scripts/pin-signing.js for this build.\nObject.defineProperty(exports, "__esModule", { value: true });\nexports.SIGNING_PIN = ${JSON.stringify(pin)};\n`;
}

/** The pin inside dist/, as this build will ship it. */
function currentPin() {
  delete require.cache[require.resolve(FILE)];
  return require(FILE).SIGNING_PIN;
}

exports.default = async function beforePack(context) {
  if (context.electronPlatformName !== 'darwin') return;
  const certificate = identity();
  if (!fs.existsSync(FILE)) throw new Error('pin-signing: run npm run build first');
  fs.writeFileSync(FILE, pinSource(context.packager.appInfo.id, certificate));
  console.log(certificate ? 'pin-signing: this build checks for its own signing certificate' : 'pin-signing: ad hoc build, no certificate to pin');
};
exports.pinSource = pinSource;
exports.currentPin = currentPin;
