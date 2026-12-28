// Re-signs the packaged app with a local code-signing certificate, if you have one.
//
// Why: sign-in cookies are encrypted with a key kept in the macOS Keychain, and the Keychain
// only hands that key to "the same app". An ad-hoc signature changes with every build, so each
// update would ask for Keychain access again. A self-signed certificate gives every build the
// same identity. Without one, the app keeps electron-builder's ad-hoc signature.
//
// Create the certificate once with Keychain Access → Certificate Assistant → Create a
// Certificate…, name "News Monitor Local Signing", type "Code Signing".
const { execFileSync, spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const NAME = process.env.NEWS_MONITOR_SIGNING_IDENTITY || 'News Monitor Local Signing';
const ENTITLEMENTS = path.join(__dirname, '..', 'build', 'entitlements.mac.plist');

function identity() {
  try {
    const out = execFileSync('security', ['find-identity', '-p', 'codesigning'], { encoding: 'utf8' });
    const line = out.split('\n').find((l) => l.includes(`"${NAME}"`));
    return line ? line.trim().split(/\s+/)[1] : null;
  } catch {
    return null;
  }
}

function signApp(app, pin) {
  const id = identity();
  // A build that expects a certificate it isn't signed with would refuse to start (NM-A08).
  if (pin && pin.certificate && pin.certificate !== id) throw new Error('sign-local: the signing certificate changed since this build was pinned; build again');
  if (!id) {
    console.log(`sign-local: no "${NAME}" certificate; keeping the ad-hoc signature.`);
    return;
  }
  // Keep the hardened runtime (NM-04): without --options runtime, re-signing would drop it and
  // DYLD_INSERT_LIBRARIES could load another program's code into the app.
  const sign = (target, deep) => {
    const entitlements = target.endsWith('.app') ? ['--entitlements', ENTITLEMENTS] : [];
    execFileSync('codesign', ['--force', ...(deep ? ['--deep'] : []), '--options', 'runtime', ...entitlements, '--timestamp=none', '--sign', id, target], { stdio: 'inherit' });
  };
  // Inside-out: helpers and frameworks first, then the app itself.
  const frameworks = path.join(app, 'Contents', 'Frameworks');
  for (const item of fs.readdirSync(frameworks)) sign(path.join(frameworks, item), true);
  sign(app, false);
  // The very check the app runs at launch.
  const { bundleCheckArgs } = require('../dist/main/securityCore.js');
  execFileSync('codesign', bundleCheckArgs(app, pin), { stdio: 'inherit' });
  // codesign -dv prints to stderr; the flags line reads e.g. "flags=0x10000(runtime)".
  const shown = spawnSync('codesign', ['-dv', app], { encoding: 'utf8' }).stderr || '';
  if (!/flags=0x[0-9a-f]+\([^)]*runtime/.test(shown)) throw new Error('sign-local: the app is not signed with the hardened runtime');
  console.log(`sign-local: signed ${path.basename(app)} with "${NAME}"`);
}

// electron-builder `afterSign` hook: runs after packaging and before the DMG/zip is made.
exports.default = async function afterSign(context) {
  if (context.electronPlatformName !== 'darwin') return;
  signApp(path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.app`), require('./pin-signing').currentPin());
};

exports.identity = identity;

// Or run directly on an already-packaged app: node scripts/sign-local.js [path/to/App.app]
if (require.main === module) {
  signApp(process.argv[2] || path.join(__dirname, '..', 'release', `mac-${process.arch === 'arm64' ? 'arm64' : 'x64'}`, 'News Monitor.app'), require('./pin-signing').currentPin());
}
