#!/usr/bin/env node
// Release check (NM-A05): is the pinned Electron the newest patch of its major version? `npm run dist`
// runs this first and stops if it isn't, because the app shows untrusted pages in signed-in sessions
// and every Electron release carries Chromium security fixes. Offline, it warns and lets the build go on.
//
//   node scripts/check-electron.js
'use strict';
const path = require('node:path');

const parse = (v) => (/^\d+\.\d+\.\d+$/.test(v) ? v.split('.').map(Number) : null);
const newer = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

/** The newest stable version in `versions` with the same major as `pinned`, or null. */
function newestOfMajor(versions, pinned) {
  const pin = parse(pinned);
  if (!pin) return null;
  const same = versions.map((v) => [v, parse(v)]).filter(([, p]) => p && p[0] === pin[0]);
  same.sort((x, y) => newer(y[1], x[1]));
  return same.length ? same[0][0] : null;
}

/** { ok, message } for a pin and the registry's version list. */
function checkPin(versions, pinned) {
  if (!parse(pinned)) return { ok: false, message: `electron must be pinned to an exact version, not "${pinned}".` };
  const newest = newestOfMajor(versions, pinned);
  if (!newest) return { ok: false, message: `The npm registry lists no version like ${pinned}.` };
  if (newer(parse(newest), parse(pinned)) > 0) return { ok: false, message: `electron ${pinned} is behind ${newest}. Upgrade it, and raise the floor in the NM-35 test, before releasing.` };
  return { ok: true, message: `electron ${pinned} is the newest ${parse(pinned)[0]}.x.` };
}

async function registryVersions(fetchImpl = fetch) {
  const res = await fetchImpl('https://registry.npmjs.org/electron', {
    headers: { accept: 'application/vnd.npm.install-v1+json' },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return Object.keys((await res.json()).versions);
}

async function main(fetchImpl) {
  const pinned = require(path.join(__dirname, '..', 'package.json')).devDependencies.electron;
  let versions;
  try {
    versions = await registryVersions(fetchImpl);
  } catch (err) {
    console.warn(`check-electron: skipped, couldn't ask the npm registry (${err.message}).`);
    return 0;
  }
  const r = checkPin(versions, pinned);
  (r.ok ? console.log : console.error)(`check-electron: ${r.message}`);
  return r.ok ? 0 : 1;
}

module.exports = { newestOfMajor, checkPin, main };

if (require.main === module) main().then((code) => process.exit(code));
