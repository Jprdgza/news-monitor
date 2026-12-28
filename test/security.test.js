// Regression tests for the security review findings (NM-xx ids).
// No Electron needed: pure modules, and the real main.js on a stub (helpers/electron-stub.js). Run: npm test
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { loadMain, event } = require('./helpers/electron-stub');

const dist = (m) => require(path.join(__dirname, '..', 'dist', 'main', m));

// ---------- NM-01: launch switches ----------
test('NM-01: packaged builds refuse every switch except the app\'s own flags', () => {
  const { unexpectedLaunchArg } = dist('securityCore.js');
  for (const ok of [[], ['--dry-run'], ['--once', '--dry-run'], ['--check-sources'], ['--test-notification'], ['-psn_0_12345']]) {
    assert.equal(unexpectedLaunchArg(ok), undefined, ok.join(' '));
  }
  for (const bad of [
    '--remote-debugging-port=9222', '--inspect', '--proxy-server=http://127.0.0.1:8080', '--ignore-certificate-errors',
    '--host-resolver-rules=MAP * 127.0.0.1', '--disable-web-security', '--no-sandbox', '--js-flags=--allow-natives-syntax',
    '--remote-allow-origins=*', '--DRY-RUN', '--dry-run=1', 'https://attacker.example/', '--user-data-dir=/tmp/x',
  ]) {
    assert.equal(unexpectedLaunchArg(['--dry-run', bad]), bad, bad);
  }
});

test('NM-01: the hasSwitch() backstop covers proxy, certificate and debugging switches', () => {
  const { DANGEROUS_SWITCHES } = dist('securityCore.js');
  for (const s of ['proxy-server', 'host-resolver-rules', 'ignore-certificate-errors', 'remote-debugging-port', 'inspect', 'disable-web-security', 'no-sandbox']) {
    assert.ok(DANGEROUS_SWITCHES.includes(s), s);
  }
});

// ---------- NM-02: feed links must stay on the source's own sites ----------
test('NM-02: feed items linking off the source, to the LAN or over http are dropped', () => {
  const { parseFeed } = dist('rssParse.js');
  const { PRESETS } = dist('sources/presets.js');
  const wsj = PRESETS.find((p) => p.id === 'wsj');
  const item = (link) => `<item><title>Story ${link}</title><link>${link}</link></item>`;
  const links = [
    'https://www.wsj.com/articles/real-story-1a2b3c4d',
    'http://192.168.1.1/cgi-bin/admin?reboot=1',
    'http://localhost:8080/admin',
    'https://attacker.example/phish',
    'https://wsj.com.attacker.example/x',
    'http://www.wsj.com/articles/plain-http-1a2b3c4d',
    'https://user:pw@www.wsj.com/articles/x-1a2b3c4d',
    'https://www.wsj.com:8443/articles/odd-port-1a2b3c4d',
  ];
  const out = [];
  parseFeed(`<rss>${links.map(item).join('')}</rss>`, wsj, out, new Set());
  assert.deepEqual(out.map((h) => h.url), ['https://www.wsj.com/articles/real-story-1a2b3c4d']);
});

test('NM-02: subdomains of a source host count as the source', () => {
  const { isOwnArticleUrl } = dist('rssParse.js');
  const s = { livePattern: 'x', hosts: ['nytimes.com'] };
  assert.ok(isOwnArticleUrl(s, 'https://www.nytimes.com/2026/11/17/us/a.html'));
  assert.ok(isOwnArticleUrl(s, 'https://nytimes.com/a'));
  assert.ok(!isOwnArticleUrl(s, 'https://evilnytimes.com/a'));
  assert.ok(!isOwnArticleUrl(s, 'javascript:alert(1)'));
});

// ---------- NM-03: hostile feeds must not freeze the app ----------
test('NM-03: a feed of unclosed <item> tags parses in linear time', () => {
  const { parseFeed } = dist('rssParse.js');
  const src = { livePattern: '/live/', hosts: ['a.com'] };
  const time = (n) => {
    const xml = '<rss>' + '<item>'.repeat(n);
    const t = process.hrtime.bigint();
    parseFeed(xml, src, [], new Set());
    return Number(process.hrtime.bigint() - t) / 1e6;
  };
  time(1000); // warm up
  // 500,000 tags is about what fits in the 3 MB cap. The old regex needed minutes for this.
  assert.ok(time(500_000) < 1000, 'unclosed items must not take quadratic time');
});

test('NM-03: oversized tags and items stay bounded', () => {
  const { parseFeed, feedItems, MAX_ITEMS } = dist('rssParse.js');
  const src = { livePattern: '/live/', hosts: ['a.com'] };
  const t = process.hrtime.bigint();
  const big = '<item><title>' + '<title>'.repeat(200_000) + '</item>';
  parseFeed(`<rss>${big}<item><title>${'<'.repeat(200_000)}</title><link>https://a.com/x</link></item></rss>`, src, [], new Set());
  assert.ok(Number(process.hrtime.bigint() - t) / 1e6 < 1000);
  const many = '<item><title>T</title><link>https://a.com/1</link></item>'.repeat(5000);
  assert.equal(feedItems(many).length, MAX_ITEMS);
});

test('NM-03: the scanner still reads normal feeds the same way', () => {
  const { parseFeed } = dist('rssParse.js');
  const src = { livePattern: '/live/', hosts: ['a.com'] };
  const out = [];
  parseFeed(
    '<rss><channel><items>skip</items><ITEM><Title><![CDATA[Fed &amp; markets]]></Title><link>https://a.com/1</link>' +
      '<description>Dek <b>bold</b></description></ITEM><item id="2"><title>Live: vote</title><link>https://a.com/live/2</link></item></channel></rss>',
    src, out, new Set()
  );
  assert.deepEqual(out.map((h) => [h.headline, h.url, h.dek, h.live]), [
    ['Fed & markets', 'https://a.com/1', 'Dek bold', false],
    ['Live: vote', 'https://a.com/live/2', '', true],
  ]);
});

test('NM-03: feed bodies over the cap are refused while streaming', async () => {
  const { readCapped } = dist('rss.js');
  const stream = (n) => new Response(new ReadableStream({
    start(c) { for (let i = 0; i < n; i++) c.enqueue(new Uint8Array(1000).fill(65)); c.close(); },
  }));
  assert.equal((await readCapped(stream(3), 5000)).length, 3000);
  await assert.rejects(readCapped(stream(10), 5000), /too large/);
  await assert.rejects(readCapped(new Response('x', { headers: { 'content-length': '999999' } }), 5000), /too large/);
});

// ---------- NM-04: hardened runtime ----------
test('NM-04: macOS builds use the hardened runtime without injection entitlements', () => {
  const fs = require('node:fs');
  const root = path.join(__dirname, '..');
  const mac = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).build.mac;
  assert.equal(mac.hardenedRuntime, true);
  const ent = fs.readFileSync(path.join(root, mac.entitlements), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
  assert.match(ent, /com\.apple\.security\.cs\.allow-jit/);
  for (const bad of ['allow-dyld-environment-variables', 'allow-unsigned-executable-memory', 'get-task-allow']) {
    assert.ok(!ent.includes(bad), bad);
  }
  // Needed until there's a Developer ID: without a Team ID, library validation refuses Electron's
  // own frameworks and the app can't start. It does not re-enable DYLD injection.
  const keys = [...ent.matchAll(/<key>([^<]+)<\/key>/g)].map((m) => m[1]).sort();
  assert.deepEqual(keys, ['com.apple.security.cs.allow-jit', 'com.apple.security.cs.disable-library-validation']);
  assert.equal(mac.entitlementsInherit, mac.entitlements);
  // The optional local re-sign must keep the runtime flag.
  assert.match(fs.readFileSync(path.join(root, 'scripts', 'sign-local.js'), 'utf8'), /'--options', 'runtime'/);
});

// ---------- NM-05: the theme's stylesheet fetch must not reach the Mac or the LAN ----------
test('NM-05: reserved and private address ranges are not public', () => {
  const { isPublicIp, isPublicHttpUrl } = dist('configCore.js');
  for (const ok of ['8.8.8.8', '151.101.1.1', '2606:4700::1111', '2a00:1450:4001::1']) assert.ok(isPublicIp(ok), ok);
  for (const bad of [
    '127.0.0.1', '10.1.2.3', '192.168.1.1', '172.16.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '198.18.0.1', '198.19.255.255',
    '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255', '192.0.2.1', '203.0.113.9', '198.51.100.1', '999.1.1.1',
    '::1', '::', 'fe80::1', 'fd00::1', 'fc00::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:192.168.0.1', '2001:db8::1', '64:ff9b::1', 'not-an-ip',
  ]) assert.ok(!isPublicIp(bad), bad);
  for (const bad of ['http://198.18.0.1/a.css', 'http://255.255.255.255/a.css', 'http://224.0.0.1/a.css', 'http://203.0.113.5/a.css']) {
    assert.ok(!isPublicHttpUrl(bad), bad);
  }
});

test('NM-05: host names that resolve to private addresses are refused', async () => {
  const { resolvesToPublicIps } = dist('configCore.js');
  const dnsStub = (table) => async (host) => {
    if (!(host in table)) throw new Error('ENOTFOUND');
    return table[host].map((address) => ({ address }));
  };
  const lookup = dnsStub({
    'cdn.example.com': ['151.101.1.1', '2a04:4e42::1'],
    '127.0.0.1.nip.io': ['127.0.0.1'],
    'localtest.me': ['127.0.0.1', '::1'],
    'mixed.example.com': ['151.101.1.1', '192.168.1.10'],
    'empty.example.com': [],
  });
  assert.equal(await resolvesToPublicIps('cdn.example.com', lookup), true);
  for (const bad of ['127.0.0.1.nip.io', 'localtest.me', 'mixed.example.com', 'empty.example.com', 'nxdomain.example.com']) {
    assert.equal(await resolvesToPublicIps(bad, lookup), false, bad);
  }
});

// ---------- NM-06 / NM-11: what the ad blocker may do in a page ----------
const fakeCosmeticEvent = (frameUrl, { subFrame = false } = {}) => {
  const css = [];
  const main = { url: frameUrl };
  const sender = { mainFrame: main, insertCSS: (c) => css.push(c), executeJavaScript: () => { throw new Error('real executeJavaScript reached'); } };
  return { e: { frameId: 1, processId: 2, senderFrame: subFrame ? { url: frameUrl } : main, sender }, css };
};

test('NM-06: downloaded scriptlets can never run in a page', async () => {
  const { guardCosmeticRequest, NO_REMOTE_RESOURCES } = dist('adblockGuard.js');
  const { e, css } = fakeCosmeticEvent('https://www.wsj.com/');
  const safe = guardCosmeticRequest(e);
  assert.ok(safe);
  assert.equal(await safe.event.sender.executeJavaScript('alert(document.cookie)', true), undefined);
  safe.event.sender.insertCSS('.ad{display:none!important}', { cssOrigin: 'user' });
  assert.deepEqual(css, ['.ad { display: none !important; }']);
  assert.deepEqual(JSON.parse(NO_REMOTE_RESOURCES), { scriptlets: [], redirects: [] });
});

test('NM-11: only the top frame gets cosmetic filters, for its own URL', () => {
  const { guardCosmeticRequest } = dist('adblockGuard.js');
  assert.equal(guardCosmeticRequest(fakeCosmeticEvent('https://ads.attacker.example/frame', { subFrame: true }).e), null);
  assert.equal(guardCosmeticRequest({ ...fakeCosmeticEvent('https://www.wsj.com/').e, senderFrame: null }), null);
  assert.equal(guardCosmeticRequest(fakeCosmeticEvent('file:///etc/passwd').e), null);
  // The URL comes from the frame, whatever the page claims.
  assert.equal(guardCosmeticRequest(fakeCosmeticEvent('https://www.wsj.com/news').e).url, 'https://www.wsj.com/news');
});

// ---------- NM-08: links to the default browser need a click ----------
test('NM-08: a page can only open its link in the browser right after a click on it, once per click', () => {
  const { LinkGate, GESTURE_INPUT_TYPES } = dist('securityCore.js');
  const gate = new LinkGate(2000);
  const u = 'https://other.example/story';
  assert.equal(gate.allowUrl(7, u, 1000), false, 'no click yet: an ad timer can\'t open anything');
  gate.noteLink(7, u, true, 10_000);
  assert.equal(gate.allowUrl(8, u, 10_100), false, 'a click in another page doesn\'t count');
  assert.equal(gate.allowUrl(7, u, 10_500), true);
  assert.equal(gate.allowUrl(7, u, 10_600), false, 'one click opens one link, not a burst');
  gate.noteLink(7, u, true, 20_000);
  assert.equal(gate.allowUrl(7, u, 22_500), false, 'too long after the click');
  gate.noteLink(7, u, true, 30_000);
  gate.forget(7);
  assert.equal(gate.allowUrl(7, u, 30_100), false);
  assert.ok(GESTURE_INPUT_TYPES.has('mouseDown') && !GESTURE_INPUT_TYPES.has('mouseMove'));
});

// ---------- NM-09: plain-text cookie copies can't linger ----------
test('NM-09: the cookie migration gives up after a few failed launches instead of keeping plain text forever', () => {
  const { cookieMigrationAfterFailure, MAX_COOKIE_MIGRATION_ATTEMPTS } = dist('securityCore.js');
  assert.deepEqual(cookieMigrationAfterFailure(undefined), { attempts: 1, giveUp: false });
  assert.deepEqual(cookieMigrationAfterFailure(1), { attempts: 2, giveUp: false });
  assert.deepEqual(cookieMigrationAfterFailure(2), { attempts: 3, giveUp: true });
  assert.equal(cookieMigrationAfterFailure(99).giveUp, true);
  assert.deepEqual(cookieMigrationAfterFailure(-5), { attempts: 1, giveUp: false });
  assert.equal(MAX_COOKIE_MIGRATION_ATTEMPTS, 3);
});

// ---------- NM-10: custom sources must be public https sites ----------
test('NM-10: custom sources on localhost, the LAN or with an http feed are refused', () => {
  const fs = require('node:fs');
  const { sanitizeConfig } = dist('configCore.js');
  const defaults = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'default-config.json'), 'utf8'));
  const c = sanitizeConfig(defaults, {
    ...structuredClone(defaults),
    sources: {
      enabled: ['ok', 'lan', 'loop', 'dotlocal', 'nip'],
      custom: [
        { id: 'ok', name: 'OK', homeUrl: 'https://news.example.com/', rssUrl: 'http://news.example.com/feed' },
        { id: 'lan', name: 'Router', homeUrl: 'https://192.168.1.1/' },
        { id: 'loop', name: 'Local', homeUrl: 'https://localhost:3000/' },
        { id: 'dotlocal', name: 'NAS', homeUrl: 'https://nas.local/' },
        { id: 'feedlan', name: 'Feed', homeUrl: 'https://news2.example.com/', rssUrl: 'https://10.0.0.2/rss' },
      ],
    },
  });
  assert.deepEqual(c.sources.custom.map((s) => s.id), ['ok', 'feedlan']);
  assert.equal(c.sources.custom[0].rssUrl, undefined, 'http feed dropped');
  assert.equal(c.sources.custom[1].rssUrl, undefined, 'LAN feed dropped');
});

// ---------- NM-12: Electron patch level ----------
test('NM-12: Electron is at least 45.4.1 (Chromium 156.0.8078.100 security backports)', () => {
  const pkg = require(path.join(__dirname, '..', 'package.json'));
  const lock = require(path.join(__dirname, '..', 'package-lock.json'));
  const atLeast = (v, min) => {
    const a = v.replace(/^[^\d]*/, '').split('.').map(Number);
    const b = min.split('.').map(Number);
    for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
    return true;
  };
  assert.ok(atLeast(pkg.devDependencies.electron, '45.4.1'), pkg.devDependencies.electron);
  assert.ok(atLeast(lock.packages['node_modules/electron'].version, '45.4.1'), lock.packages['node_modules/electron'].version);
});

// ---------- NM-35: Electron pinned to the newest 45.x ----------
// Raise this floor to the newest Electron 45.x before every release.
test('NM-35: Electron is at least 45.8.2 and pinned to an exact version', () => {
  const pkg = require(path.join(__dirname, '..', 'package.json'));
  const lock = require(path.join(__dirname, '..', 'package-lock.json'));
  const spec = pkg.devDependencies.electron;
  assert.match(spec, /^\d+\.\d+\.\d+$/, `electron must be an exact version, not a range: ${spec}`);
  const v = lock.packages['node_modules/electron'].version;
  assert.equal(v, spec, 'lockfile matches package.json');
  const [a, b, c] = v.split('.').map(Number);
  assert.equal(a, 45, 'still on the 45 line');
  assert.ok(b > 8 || (b === 8 && c >= 2), v);
});

test('NM-A05: a release build stops when the pinned Electron is behind the newest patch of its major', async (t) => {
  const { newestOfMajor, checkPin, main } = require(path.join(__dirname, '..', 'scripts', 'check-electron.js'));
  const versions = ['44.9.9', '45.0.0-beta.3', '45.6.1', '45.10.0', '45.8.2', '46.0.0'];
  assert.equal(newestOfMajor(versions, '45.6.1'), '45.10.0', 'numeric order, no prereleases, same major');
  assert.equal(checkPin(versions, '45.8.2').ok, false);
  assert.equal(checkPin(versions, '45.10.0').ok, true);
  assert.equal(checkPin(versions, '^45.10.0').ok, false, 'a range is not a pin');
  t.mock.method(console, 'warn', () => {});
  t.mock.method(console, 'error', () => {});
  assert.equal(await main(async () => { throw new Error('offline'); }), 0, 'skipped offline');
  assert.equal(await main(async () => Response.json({ versions: { '45.99.0': {} } })), 1, 'an old pin fails the build');
  assert.match(require(path.join(__dirname, '..', 'package.json')).scripts.dist, /^node scripts\/check-electron\.js && /);
});

// ---------- NM-13: fuses ----------
// grantFileProtocolExtraPrivileges can be off because the UI comes from app:// (NM-A16). With pages on
// file://, turning it off left the window blank: file:// can then no longer read app.asar.
test('NM-13: Electron fuses are all set to their locked-down values', () => {
  const fuses = require(path.join(__dirname, '..', 'package.json')).build.electronFuses;
  assert.deepEqual(fuses, {
    runAsNode: false,
    enableNodeOptionsEnvironmentVariable: false,
    enableNodeCliInspectArguments: false,
    onlyLoadAppFromAsar: true,
    enableCookieEncryption: true,
    enableEmbeddedAsarIntegrityValidation: true,
    grantFileProtocolExtraPrivileges: false,
  });
});

// ---------- NM-14: default session permissions ----------
test('NM-14: the default session denies every permission request and check', () => {
  // main.js needs Electron to load, so check the built code directly (as the theme test does).
  const js = require('node:fs').readFileSync(path.join(__dirname, '..', 'dist', 'main', 'main.js'), 'utf8');
  assert.match(js, /defaultSession\.setPermissionRequestHandler\(\(_wc, _permission, cb\) => cb\(false\)\)/);
  assert.match(js, /defaultSession\.setPermissionCheckHandler\(\(\) => false\)/);
});

// ---------- NM-15: the log is private ----------
test('NM-15: the log file and its folder are owner-only, including ones made by older versions', (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nm15-'));
  const electron = require('electron');
  const getPath = electron.app?.getPath;
  if (typeof getPath !== 'function') return t.skip('needs an electron stub: plain Node has no app.getPath');
  electron.app.getPath = () => dir;
  try {
    fs.mkdirSync(path.join(dir, 'logs'), { mode: 0o755 });
    fs.writeFileSync(path.join(dir, 'logs', 'news-monitor.log'), 'old\n', { mode: 0o644 });
    dist('log.js').log.info('hello');
    assert.equal(fs.statSync(path.join(dir, 'logs')).mode & 0o777, 0o700);
    assert.equal(fs.statSync(path.join(dir, 'logs', 'news-monitor.log')).mode & 0o777, 0o600);
  } finally {
    electron.app.getPath = getPath;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('NM-16: the README says when the app reads its cookie file directly', () => {
  const fs = require('node:fs');
  const root = path.join(__dirname, '..');
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  const security = fs.readFileSync(path.join(root, 'src', 'main', 'security.ts'), 'utf8');
  // The cookie migration opens Chromium's Cookies SQLite file itself, so the README can't promise otherwise.
  assert.match(security, /Cookies/);
  assert.doesNotMatch(readme, /never[^.\n]*read by the app outside Chromium/i);
  assert.match(readme, /reads its cookie file directly only to move cookies saved by older versions/);
});

test('NM-18: no build package is on a minimatch version hit by GHSA-g3hv-75wg-m249', () => {
  const lock = require(path.join(__dirname, '..', 'package-lock.json'));
  const bad = [];
  for (const [where, info] of Object.entries(lock.packages)) {
    if (!where.endsWith('node_modules/minimatch')) continue;
    const [maj, min, pat] = info.version.split('.').map(Number);
    const vulnerable = maj >= 7 && (maj < 11 || (maj === 11 && min === 0 && pat < 1));
    if (vulnerable) bad.push(`${where}@${info.version}`);
  }
  assert.deepEqual(bad, []);
  // Overrides are scoped to the vulnerable majors, so packages that need minimatch 3 or 5 keep them.
  const { overrides } = require(path.join(__dirname, '..', 'package.json'));
  for (const k of ['minimatch@^9.0.0', 'minimatch@^10.0.0']) assert.ok(k in overrides, k);
  assert.ok(!('minimatch' in overrides), 'no unscoped minimatch override');
});

// ---------- NM-36: build toolchain audit ----------
test('NM-36, NM-A17: the lockfile has no build package on a vulnerable version', () => {
  const lock = require(path.join(__dirname, '..', 'package-lock.json'));
  const ver = (v) => v.split('.').map(Number);
  const below = (v, min) => {
    const a = ver(v), b = ver(min);
    for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i];
    return false;
  };
  // Per package: is this version hit by an advisory npm audit reported on 2026-12-04?
  const vulnerable = {
    tar: (v) => below(v, '8.0.2'),
    'cross-spawn': (v) => ver(v)[0] === 7 && below(v, '7.1.1'),
    glob: (v) => below(v, '14.0.6'),
    rimraf: (v) => (ver(v)[0] >= 2 && below(v, '3.0.3')) || (ver(v)[0] >= 4 && below(v, '6.1.4')),
    minimatch: (v) => ver(v)[0] === 11 && below(v, '11.0.10'),
    '@electron/asar': (v) => below(v, '4.3.2'),
    plist: (v) => below(v, '5.0.1'), // NM-A17
    semver: (v) => ver(v)[0] === 7 && below(v, '7.8.6'), // NM-A17
  };
  const bad = [];
  for (const [where, info] of Object.entries(lock.packages)) {
    const name = where.split('node_modules/').pop();
    if (vulnerable[name] && vulnerable[name](info.version)) bad.push(`${where}@${info.version}`);
  }
  assert.deepEqual(bad, []);
  // Overrides are keyed by the vulnerable range only, so nothing else is pulled up a major.
  const { overrides } = require(path.join(__dirname, '..', 'package.json'));
  for (const k of Object.keys(overrides)) assert.match(k, /@\^\d+\.\d+\.\d+$/, `override ${k} is range-keyed`);
});

test('NM-36: npm audit of the lockfile finds nothing at moderate or above (skipped offline)', (t) => {
  const { spawnSync } = require('node:child_process');
  const r = spawnSync('npm', ['audit', '--package-lock-only', '--audit-level=moderate', '--json'], {
    cwd: path.join(__dirname, '..'),
    encoding: 'utf8',
    timeout: 60000,
  });
  let report;
  try {
    report = JSON.parse(r.stdout);
  } catch {
    return t.skip('npm audit gave no report (offline?)');
  }
  if (report.error || !report.metadata) return t.skip(`npm audit unavailable: ${report.error?.code ?? 'no metadata'}`);
  const v = report.metadata.vulnerabilities;
  assert.equal(v.moderate + v.high + v.critical, 0, JSON.stringify(v));
});

// NM-07: update signatures. The key pair here is made fresh for the test and thrown away.
const testReleaseKey = () => require('node:crypto').generateKeyPairSync('ed25519');
const pemOf = (k) => k.export({ type: 'spki', format: 'pem' }).toString();

test('NM-07: a signed update verifies, and any change to file, name or version is refused', () => {
  const { verifyUpdateFile } = dist('updateVerify.js');
  const signer = require(path.join(__dirname, '..', 'scripts', 'sign-release.js'));
  const fs = require('node:fs');
  const os = require('node:os');
  const { privateKey, publicKey } = testReleaseKey();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nm07-'));
  try {
    const file = path.join(dir, 'News-Monitor-1.2.0-arm64.dmg');
    fs.writeFileSync(file, Buffer.from('pretend disk image'));
    const sig = signer.signFile(file, '1.2.0', privateKey);
    const bytes = fs.readFileSync(file);
    const pub = pemOf(publicKey);
    assert.equal(verifyUpdateFile(bytes, '1.2.0', 'News-Monitor-1.2.0-arm64.dmg', sig, pub), true);
    assert.equal(verifyUpdateFile(Buffer.from('tampered disk image'), '1.2.0', 'News-Monitor-1.2.0-arm64.dmg', sig, pub), false, 'changed bytes');
    assert.equal(verifyUpdateFile(bytes, '1.3.0', 'News-Monitor-1.2.0-arm64.dmg', sig, pub), false, 'old file passed off as a newer version');
    assert.equal(verifyUpdateFile(bytes, '1.2.0', 'News-Monitor-1.2.0-x64.dmg', sig, pub), false, 'other architecture');
    assert.equal(verifyUpdateFile(bytes, '1.2.0', 'News-Monitor-1.2.0-arm64.dmg', sig, pemOf(testReleaseKey().publicKey)), false, 'other key');
    assert.equal(verifyUpdateFile(bytes, '1.2.0', 'News-Monitor-1.2.0-arm64.dmg', sig, ''), false, 'no key');
    assert.equal(verifyUpdateFile(bytes, '1.2.0', 'News-Monitor-1.2.0-arm64.dmg', 'AAAA', pub), false, 'short signature');
    const rsa = require('node:crypto').generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey;
    assert.equal(verifyUpdateFile(bytes, '1.2.0', 'News-Monitor-1.2.0-arm64.dmg', sig, pemOf(rsa)), false, 'non-Ed25519 key');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('NM-07: the signing script reads the key as base64 DER or PEM and derives the same public key', () => {
  const signer = require(path.join(__dirname, '..', 'scripts', 'sign-release.js'));
  const { privateKey, publicKey } = testReleaseKey();
  const der = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  assert.equal(signer.publicPem(signer.privateKeyFrom(der + '\n')), pemOf(publicKey).trim());
  assert.equal(signer.publicPem(signer.privateKeyFrom(pem)), pemOf(publicKey).trim());
  assert.throws(() => signer.privateKeyFrom(''), /No private key/);
  // The repo never carries a private key.
  const fs = require('node:fs');
  const tracked = require('node:child_process').execFileSync('git', ['ls-files'], { cwd: path.join(__dirname, '..'), encoding: 'utf8' }).split('\n');
  const leaked = tracked.filter((f) => f && !f.startsWith('node_modules/') && /-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{40}/.test(fs.existsSync(path.join(__dirname, '..', f)) ? fs.readFileSync(path.join(__dirname, '..', f), 'latin1') : ''));
  assert.deepEqual(leaked, []);
});

test('NM-07: the update check only takes a DMG and its signature from the release itself', () => {
  const { parseRelease } = dist('update.js');
  const base = 'https://github.com/Jprdgza/news-monitor/releases/download/v1.2.0/';
  const asset = (name, url = base + name) => ({ name, browser_download_url: url });
  const rel = { tag_name: 'v1.2.0', html_url: 'https://github.com/Jprdgza/news-monitor/releases/tag/v1.2.0',
    assets: [asset('News-Monitor-1.2.0-arm64.dmg'), asset('News-Monitor-1.2.0-arm64.dmg.sig'), asset('News-Monitor-1.2.0-x64.dmg')] };
  const arm = parseRelease(rel, '1.0.3', 'arm64');
  assert.equal(arm.fileName, 'News-Monitor-1.2.0-arm64.dmg');
  assert.equal(arm.signatureUrl, base + 'News-Monitor-1.2.0-arm64.dmg.sig');
  assert.equal(parseRelease(rel, '1.0.3', 'x64').signatureUrl, undefined, 'no signature for x64 in this release');
  // An asset from another release's folder (an older, validly signed DMG) isn't accepted for this version.
  const replay = { ...rel, assets: [asset('News-Monitor-1.2.0-arm64.dmg', 'https://github.com/Jprdgza/news-monitor/releases/download/v1.0.0/News-Monitor-1.2.0-arm64.dmg')] };
  assert.equal(parseRelease(replay, '1.0.3', 'arm64').fileName, undefined);
});

test('NM-07: with a release key set, the app verifies before opening and refuses unsigned updates', () => {
  const src = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'update.ts'), 'utf8');
  const body = src.slice(src.indexOf('export async function downloadUpdate'));
  assert.ok(body.indexOf('verifyUpdateFile(') > 0 && body.indexOf('verifyUpdateFile(') < body.indexOf('shell.openPath('), 'verify comes before open');
  assert.match(body, /if \(!u\.fileName \|\| !u\.signatureUrl\) return refuse/);
  assert.match(body, /mode: 0o600/);
});

// ---------- NM-19: downloads need a click in a visible tab ----------
test('NM-19: a page can start a download only from a visible tab, right after a click there', () => {
  const { downloadAllowed } = dist('securityCore.js');
  assert.equal(downloadAllowed({ hidden: true, gesture: true }), false, 'hidden check windows never download');
  assert.equal(downloadAllowed({ hidden: true, gesture: false }), false);
  assert.equal(downloadAllowed({ hidden: false, gesture: false }), false, 'an ad timer in a tab can\'t start one');
  assert.equal(downloadAllowed({ hidden: false, gesture: true }), true, 'a click on a download link still works');
});

test('NM-19: every site session and the default session handle will-download', () => {
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  const sessions = read('sessions.ts');
  const prep = sessions.slice(sessions.indexOf('export function prepareSession'));
  assert.match(prep, /ses\.on\('will-download'/);
  assert.match(prep, /lightweightContents\.has\(wc\.id\)/);
  assert.match(prep, /e\.preventDefault\(\)/);
  const main = read('main.ts');
  assert.match(main, /session\.defaultSession\.on\('will-download', \(e\) => e\.preventDefault\(\)\)/);
  assert.match(main, /setDownloadGesture\(/);
});

// ---------- NM-20: sign-in popups need a click ----------
test('NM-20: a sign-in popup opens only right after a click, and only for a listed provider', () => {
  const { LinkGate, identityPopupAllowed } = dist('securityCore.js');
  const isIdentityProvider = (u) => ['accounts.google.com', 'appleid.apple.com'].includes(new URL(u).hostname);
  const gate = new LinkGate(2000);
  const g = 'https://accounts.google.com/o/oauth2/v2/auth?client_id=x';
  assert.equal(identityPopupAllowed(isIdentityProvider(g), gate, 3, g, 1000), false, 'an ad timer can\'t pop up a consent screen');
  gate.noteLink(3, g, true, 5000);
  const evil = 'https://attacker.example/';
  assert.equal(identityPopupAllowed(isIdentityProvider(evil), gate, 3, evil, 5100), false);
  assert.equal(identityPopupAllowed(isIdentityProvider(g), gate, 3, g, 5200), true, 'a non-provider URL didn\'t use up the click');
  assert.equal(identityPopupAllowed(isIdentityProvider(g), gate, 3, g, 5300), false, 'one click, one popup');
  const main = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'main.ts'), 'utf8');
  assert.doesNotMatch(main, /isIdentityProvider\(url\)\) return \{ action: 'allow'/, 'no open handler allows a sign-in popup without the click check');
  assert.equal((main.match(/return signInPopup\(/g) || []).length, 2, 'both open handlers go through signInPopup');
});

// ---------- NM-32: the link gate ----------
test('NM-32: a click anywhere in the tab is not enough; only the top page\'s report of that exact link opens it', () => {
  const { LinkGate, GESTURE_INPUT_TYPES } = dist('securityCore.js');
  const gate = new LinkGate(2000);
  const ad = 'https://phish.example/login';
  // A recorded tab gesture (click, Space to scroll) without a matching link report allows nothing.
  gate.noteClick(1, 1000);
  assert.equal(gate.allowUrl(1, ad, 1100), false, 'tab click, no link report');
  assert.equal(gate.allowProviderPopup(1, 'https://accounts.google.com/o/oauth2/auth', 1100), false, 'tab click opens no sign-in popup');
  // A report from a non-main frame (an ad iframe) is ignored.
  gate.noteLink(1, ad, false, 2000);
  assert.equal(gate.allowUrl(1, ad, 2100), false, 'report from an iframe');
  // The matching URL is allowed once; a different URL in the same window is refused.
  const link = 'https://www.example.com/article?id=1';
  gate.noteLink(1, link, true, 3000);
  assert.equal(gate.allowUrl(1, ad, 3100), false, 'another URL in the same 2 s');
  assert.equal(gate.allowUrl(1, 'https://WWW.example.com/article?id=1', 3200), true, 'same link after new URL().href');
  assert.equal(gate.allowUrl(1, link, 3300), false, 'used once');
  // Keyboard: Space and arrow keys never allow anything; only the preload's Enter-on-link report counts.
  for (const t of ['rawKeyDown', 'keyDown', 'char', 'keyUp']) assert.ok(!GESTURE_INPUT_TYPES.has(t), t);
  // A click inside the provider's own button frame allows one popup to that provider only.
  gate.noteProviderClick(1, 'accounts.google.com', 4000);
  assert.equal(gate.allowProviderPopup(1, 'https://appleid.apple.com/auth', 4100), false, 'another provider');
  assert.equal(gate.allowProviderPopup(1, 'https://accounts.google.com/o/oauth2/auth?x=1', 4200), true);
  assert.equal(gate.allowProviderPopup(1, 'https://accounts.google.com/o/oauth2/auth?x=1', 4300), false, 'once');
  // The confirmation fallback needs a real click and is used once.
  gate.noteClick(2, 5000);
  assert.equal(gate.recentClick(2, 5100), true);
  assert.equal(gate.recentClick(2, 5200), false);
});

test('NM-32: link reports come only from the tab\'s own top-level page, and every opener uses the gate', () => {
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  const main = read('main.ts');
  const pre = read('linkPreload.ts');
  assert.match(pre, /window\.top === window/);
  assert.match(pre, /e\.isTrusted/);
  assert.match(pre, /addEventListener\('click', onClick, true\)/);
  assert.match(pre, /e\.key !== 'Enter'/);
  const clicked = main.slice(main.indexOf("ipcMain.on('nm-link:clicked'"), main.indexOf("ipcMain.on('nm-link:frame-click'"));
  assert.match(clicked, /frame\.frameTreeNodeId === e\.sender\.mainFrame\.frameTreeNodeId/);
  assert.match(clicked, /ownsUrl\(source, frame\.url\)/);
  const frameClick = main.slice(main.indexOf("ipcMain.on('nm-link:frame-click'"));
  assert.match(frameClick, /isIdentityProvider\(frame\.url\)/);
  assert.match(main, /setDownloadGesture\(\(wc, url\) => linkGate\.allowUrl\(wc\.id, url, Date\.now\(\)\)\)/);
  assert.match(main, /if \(linkGate\.allowUrl\(wc\.id, url, Date\.now\(\)\)\) \{\s*void shell\.openExternal\(url\)/);
  assert.match(main, /defaultId: 0,\s*cancelId: 0/);
  assert.doesNotMatch(main, /ExternalOpenGate|noteGesture/);
  const sessions = read('sessions.ts');
  assert.match(sessions, /registerPreloadScript\(\{ type: 'frame', filePath: path\.join\(__dirname, 'linkPreload\.js'\) \}\)/);
  assert.match(sessions, /downloadGesture\(wc, linkUrl\)/);
});

// ---------- NM-33: popups and tabs pinned to their hosts ----------
test('NM-33: sign-in popups stay on the provider and the source; tabs stay on their source', () => {
  const { navigationAllowed, isIdentityProvider } = dist('securityCore.js');
  const nyt = ['nytimes.com', 'nyt.com'];
  const popup = (url) => navigationAllowed({ url, kind: 'popup', sourceHosts: nyt });
  const tab = (url) => navigationAllowed({ url, kind: 'tab', sourceHosts: nyt });
  assert.equal(popup('https://phish.example/login'), false, 'popup navigation to a non-provider host');
  assert.equal(popup('https://accounts.google.com/signin/v2/challenge'), true);
  assert.equal(popup('https://accounts.youtube.com/accounts/SetSID'), true, 'a step of Google\'s own flow');
  assert.equal(popup('https://myaccount.nytimes.com/auth/google-callback?code=x'), true, 'OAuth return to the source');
  assert.equal(popup('http://www.nytimes.com/'), false, 'plain http in a sign-in window');
  assert.equal(popup('https://www.facebook.com/some.scam.page'), false, 'any Facebook page is not sign-in');
  assert.equal(popup('https://www.facebook.com/v19.0/dialog/oauth?client_id=1'), true);
  assert.equal(popup('https://m.facebook.com/login.php'), true);
  assert.equal(popup('file:///etc/passwd'), false);
  assert.equal(tab('https://www.nytimes.com/2026/12/04/world/x.html'), true);
  assert.equal(tab('https://cooking.nytimes.com/'), true);
  assert.equal(tab('http://www.nytimes.com/'), false, 'plain http in a tab (NM-A03)');
  assert.equal(tab('https://evil.example/'), false, 'tab navigation off-site');
  assert.equal(tab('https://nytimes.com.evil.example/'), false, 'look-alike host');
  assert.equal(tab('https://accounts.google.com/o/oauth2/v2/auth'), true, 'publisher sign-in through Google in the tab');
  assert.equal(isIdentityProvider('https://www.facebook.com/groups/x'), false);
  assert.equal(isIdentityProvider('https://www.facebook.com/dialog/oauth?x=1'), true);
  assert.equal(isIdentityProvider('https://accounts.google.com/x'), true);
  assert.equal(isIdentityProvider('http://accounts.google.com/x'), false);
});

test('NM-33: popups close and tabs refuse off-site navigations and redirects', () => {
  const main = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'main.ts'), 'utf8');
  assert.match(main, /guardPopup\(child, hosts,/);
  const security = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'security.ts'), 'utf8');
  for (const ev of ['will-navigate', 'will-frame-navigate', 'will-redirect']) assert.match(security, new RegExp(`wc\\.on\\('${ev}'`));
  assert.match(main, /navigationAllowed\(\{ url, kind: 'tab', sourceHosts: source\.hosts \}\)/);
  assert.match(main, /wc\.on\('will-redirect', \(e\) => \{\s*if \(e\.isMainFrame\) keepOnSite\(e, e\.url, navStart\)/);
  assert.match(main, /linkGate\.allowUrl\(wc\.id, clickedUrl, Date\.now\(\)\)\) \{\s*void shell\.openExternal\(url\)/);
  const readme = require('node:fs').readFileSync(path.join(__dirname, '..', 'README.md'), 'utf8');
  assert.match(readme, /if it tries to go anywhere else, it closes/);
});

// ---------- NM-34: the ad blocker never rewrites a site's CSP ----------
test('NM-34: responses keep the site\'s headers byte for byte; the blocker\'s header hook is never called', () => {
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', f), 'utf8');
  const sessions = read('src/main/sessions.ts');
  assert.doesNotMatch(sessions, /blocker!?\.onHeadersReceived\(/, 'the $csp merge path is gone');
  const hook = sessions.slice(sessions.indexOf('ses.webRequest.onHeadersReceived('), sessions.indexOf('ses.webRequest.onHeadersReceived(null)'));
  assert.doesNotMatch(hook, /responseHeaders/, 'no listener rewrites response headers');
  assert.match(hook, /cb\(\{\}\)/);
  assert.match(read('README.md'), /never changes a site's response headers/);
});

// ---------- NM-38: the theme proxy is https only ----------
test('NM-38: an http stylesheet URL returns null and makes no request', async () => {
  const { isThemeFetchUrl, pinnedFetch } = dist('netGuard.js');
  assert.equal(isThemeFetchUrl('http://cdn.example.com/site.css'), false);
  assert.equal(isThemeFetchUrl('https://cdn.example.com:8443/site.css'), false, 'non-default port');
  assert.equal(isThemeFetchUrl('https://cdn.example.com/site.css'), true);
  let requests = 0;
  const request = () => { requests++; throw new Error('should not connect'); };
  let lookups = 0;
  const lookup = (h, o, cb) => { lookups++; cb(null, [{ address: '93.184.215.14', family: 4 }]); };
  await assert.rejects(pinnedFetch({ lookup, request })('http://cdn.example.com/site.css', { redirect: 'manual', credentials: 'omit' }), /http: not allowed/);
  assert.equal(requests + lookups, 0, 'no DNS lookup, no request');
  const theme = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'theme.ts'), 'utf8');
  const handler = theme.slice(theme.indexOf("ipcMain.handle('nm-theme:fetch'"));
  assert.ok(handler.indexOf('isThemeFetchUrl(url)') > 0 && handler.indexOf('isThemeFetchUrl(url)') < handler.indexOf('pinnedFetch('), 'checked before any fetch');
});

// ---------- NM-39: hidden checks never call into the page's own world ----------
test('NM-39: no plain executeJavaScript( call remains in pageLoader.ts', () => {
  const src = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'pageLoader.ts'), 'utf8');
  assert.doesNotMatch(src, /\.executeJavaScript\(/);
  assert.match(src, /executeJavaScriptInIsolatedWorld\(ISOLATED_WORLD, \[\{ code: 'window\.scrollTo\(0, 2500\); 0' \}\]\)/);
});

// ---------- NM-42: device and screen-capture handlers ----------
test('NM-42: every session refuses devices and screen capture, and the permission helper denies them too', () => {
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  const sessions = read('sessions.ts');
  const deny = sessions.slice(sessions.indexOf('export function denyDevices'), sessions.indexOf('/** Set up (or refresh)'));
  assert.match(deny, /setDevicePermissionHandler\(\(\) => false\)/);
  assert.match(deny, /setDisplayMediaRequestHandler\(\(_req, cb\) => cb\(null\)\)/);
  for (const ev of ['select-hid-device', 'select-usb-device', 'select-serial-port']) assert.match(deny, new RegExp(`ses\\.on\\('${ev}', \\(e[^]*?e\\.preventDefault\\(\\)`), ev);
  assert.match(sessions.slice(sessions.indexOf('export function prepareSession')), /denyDevices\(ses\)/);
  const main = read('main.ts');
  assert.match(main, /denyDevices\(session\.defaultSession\)/);
  assert.match(main, /contents\.on\('select-bluetooth-device', \(e, _devices, cb\) => \{\s*e\.preventDefault\(\);\s*cb\(''\);/);
  const { permissionAllowed } = dist('securityCore.js');
  for (const permission of ['hid', 'serial', 'usb', 'bluetooth', 'display-capture', 'media', 'geolocation']) {
    assert.equal(permissionAllowed({ permission, isMainFrame: true, requestingUrl: 'https://www.nytimes.com/', source: { hosts: ['nytimes.com'] } }), false, permission);
  }
});

// ---------- NM-41: public files don't point at the private notes ----------
test('NM-41: public-bound files never name the private repo, and the signing docs never print the private key', () => {
  const fs = require('node:fs');
  const { spawnSync } = require('node:child_process');
  const root = path.join(__dirname, '..');
  const ls = spawnSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' });
  if (ls.status !== 0) return; // not a git checkout
  const privateName = ['news', 'monitor', 'private'].join('-');
  const isPrivate = (f) => f.startsWith('security-review/') || f === 'HANDOFF.md' || f === 'CLAUDE.md';
  const offenders = ls.stdout.split('\n').filter((f) => f && !isPrivate(f) && f !== 'package-lock.json')
    .filter((f) => { try { return fs.readFileSync(path.join(root, f), 'utf8').toLowerCase().includes(privateName); } catch { return false; } });
  assert.deepEqual(offenders, [], 'public-bound files naming the private repo');
  // No public-bound file points readers at the private notes (built from parts so this file doesn't match itself).
  const pointer = new RegExp(['see', 'HANDOFF'].join(' ') + '|' + ['REPORT', 'md'].join('\\.'), 'i');
  const pointing = ls.stdout.split('\n').filter((f) => f && !isPrivate(f) && f !== 'package-lock.json')
    .filter((f) => { try { return pointer.test(fs.readFileSync(path.join(root, f), 'utf8')); } catch { return false; } });
  assert.deepEqual(pointing, [], 'public-bound files pointing at the private notes');
  for (const f of ['.npmrc', 'src/main/adblockGuard.ts', 'scripts/git-hooks/pre-push']) {
    const text = fs.readFileSync(path.join(root, f), 'utf8').split('\n').filter((l) => !/^private=/.test(l)).join('\n');
    assert.doesNotMatch(text, /exploit/i, f);
  }
  const doc = fs.readFileSync(path.join(root, 'docs', 'RELEASE-SIGNING.md'), 'utf8');
  assert.doesNotMatch(doc, /console\.log\([^)]*privateKey/);
  assert.doesNotMatch(doc, /add-generic-password[^\n]*-w\s*$/m, 'no paste-at-the-prompt step');
  const script = fs.readFileSync(path.join(root, 'scripts', 'make-signing-key.js'), 'utf8').split('\n').filter((l) => !/^\s*\/\//.test(l)).join('\n');
  assert.match(script, /spawnSync\('security', \['-i'\], \{\s*input:/, 'key goes to security on stdin, not argv');
  assert.doesNotMatch(script, /console\.(log|error)\([^)]*secret/);
  assert.doesNotMatch(script, /writeFileSync|clipboard|pbcopy/);
});

// ---------- NM-37: library validation off, so the app checks its own bundle ----------
test('NM-37: a packaged build verifies its own bundle before any session opens; dev runs skip it', () => {
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', f), 'utf8');
  const ent = read('build/entitlements.mac.plist');
  assert.match(ent, /com\.apple\.security\.cs\.disable-library-validation/, 'the reason for the check is still there');
  const sec = read('src/main/security.ts');
  const fn = sec.slice(sec.indexOf('export function verifyOwnBundle'));
  assert.match(fn, /if \(!app\.isPackaged \|\| process\.platform !== 'darwin'\) return Promise\.resolve\('ok'\);/, 'only when packaged');
  assert.match(fn, /execFile\('\/usr\/bin\/codesign', args,/);
  const main = read('src/main/main.ts');
  const ready = main.slice(main.indexOf('app.whenReady().then(async'));
  const check = ready.indexOf('await verifyOwnBundle()');
  assert.ok(check > 0, 'startup awaits the check');
  for (const later of ['session.defaultSession.setPermissionRequestHandler', 'loadConfig()', 'prepareCookieMigration()', 'store.load()']) {
    assert.ok(ready.indexOf(later) > check, `${later} comes after the check`);
  }
  assert.match(ready.slice(check, check + 1400), /app\.exit\(1\)/, 'a modified bundle quits');
});

// ---------- NM-21: dependency install scripts ----------
test('NM-21: npm never runs dependency install scripts, and no new dependency needs one', () => {
  const fs = require('node:fs');
  const root = path.join(__dirname, '..');
  assert.match(fs.readFileSync(path.join(root, '.npmrc'), 'utf8'), /^ignore-scripts=true$/m);
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  // electron-winstaller only picks a Windows 7-Zip binary; this Mac-only app never needs it.
  const KNOWN = new Set(['electron-winstaller']);
  const withScripts = Object.entries(lock.packages)
    .filter(([p, v]) => p && v.hasInstallScript)
    .map(([p]) => p.split('node_modules/').pop());
  assert.deepEqual(withScripts.filter((n) => !KNOWN.has(n)), [], 'review any new package with an install script before allowing it');
  for (const [p, v] of Object.entries(lock.packages)) {
    if (!p || v.link) continue;
    assert.ok(v.resolved?.startsWith('https://registry.npmjs.org/') && v.integrity, `${p} comes from the npm registry with an integrity hash`);
  }
});

// ---------- The security review stays off the public repo ----------
test('pre-push guard blocks the security review from the public repo only', () => {
  const fs = require('node:fs');
  const hook = path.join(__dirname, '..', 'scripts', 'git-hooks', 'pre-push');
  assert.ok(fs.statSync(hook).mode & 0o111, 'hook is executable');
  const src = fs.readFileSync(hook, 'utf8');
  assert.match(src, /security-review\/\|HANDOFF\\\.md\$\|CLAUDE\\\.md\$/);
  assert.match(src, /--not --remotes=/, 'checks every new commit, not just the tip');
  // Run it: a push of this repo's HEAD (which has the review) to the public URL, in any letter case, is refused.
  const { spawnSync } = require('node:child_process');
  const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: path.join(__dirname, '..'), encoding: 'utf8' }).stdout.trim();
  if (!/^[0-9a-f]{40}$/.test(head)) return; // not a git checkout (e.g. a source tarball)
  if (!fs.existsSync(path.join(__dirname, '..', 'security-review'))) return; // a checkout without the private notes
  const push = (url, remote = 'origin') =>
    spawnSync('sh', [hook, remote, url], { cwd: path.join(__dirname, '..'), input: `refs/heads/x ${head} refs/heads/x ${'0'.repeat(40)}\n`, encoding: 'utf8' }).status;
  for (const url of ['https://github.com/Jprdgza/news-monitor.git', 'git@github.com:JPRDGZA/News-Monitor.git', 'https://github.com/jprdgza/news-monitor/']) {
    assert.equal(push(url), 1, url);
  }
  assert.equal(push('https://github.com/Jprdgza/another-repo.git'), 0);
});

test('NM-40: the pre-push guard catches every spelling of the public URL, and the remote named public', () => {
  const fs = require('node:fs');
  const { spawnSync } = require('node:child_process');
  const root = path.join(__dirname, '..');
  const hook = path.join(root, 'scripts', 'git-hooks', 'pre-push');
  const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
  if (!/^[0-9a-f]{40}$/.test(head) || !fs.existsSync(path.join(root, 'security-review'))) return;
  const push = (url, remote = 'origin') =>
    spawnSync('sh', [hook, remote, url], { cwd: root, input: `refs/heads/x ${head} refs/heads/x ${'0'.repeat(40)}\n`, encoding: 'utf8' }).status;
  for (const url of [
    'https://github.com/Jprdgza/news-monitor.git/',
    'https://github.com/Jprdgza/news-monitor/.git',
    'https://github.com/jprdgza//news-monitor',
    'https://github.com//jprdgza/news-monitor//',
    'ssh://git@github.com/Jprdgza/news-monitor.git',
    'ssh://git@github.com:22/jprdgza/news-monitor',
    'git@github.com:jprdgza/news-monitor',
    'git@github.com:/jprdgza/news-monitor.git/',
    'HTTPS://GITHUB.COM/JPRDGZA/NEWS-MONITOR',
  ]) {
    assert.equal(push(url), 1, url);
  }
  assert.equal(push('https://example.invalid/anything.git', 'public'), 1, 'remote named public');
  for (const url of ['https://github.com/Jprdgza/another-repo.git', 'https://github.com/someone/news-monitor', 'https://github.com/jprdgza/news-monitor-fork']) {
    assert.equal(push(url), 0, url);
  }
});

test('NM-23: only the source\'s own top-level page gets full screen or clipboard writes; iframes never do', () => {
  const { permissionAllowed } = dist('securityCore.js');
  const source = { hosts: ['nytimes.com', 'nyt.com'] };
  for (const permission of ['fullscreen', 'clipboard-sanitized-write']) {
    const ask = (isMainFrame, requestingUrl) => permissionAllowed({ permission, isMainFrame, requestingUrl, source });
    assert.equal(ask(false, 'https://ads.doubleclick.net/frame'), false, `${permission}: ad iframe`);
    assert.equal(ask(false, 'https://www.nytimes.com/embed'), false, `${permission}: own-host iframe`);
    assert.equal(ask(true, 'https://www.nytimes.com/video'), true, `${permission}: own-host main frame`);
    assert.equal(ask(true, 'https://evil.example/'), false, `${permission}: main frame on another host`);
    assert.equal(ask(true, 'https://nytimes.com.evil.example/'), false, `${permission}: look-alike host`);
    assert.equal(ask(true, 'http://www.nytimes.com/'), false, `${permission}: http`);
  }
  assert.equal(permissionAllowed({ permission: 'geolocation', isMainFrame: true, requestingUrl: 'https://www.nytimes.com/', source }), false);
  // Known video players embedded in the source's own page may go full screen; never the clipboard,
  // never on another site's page, never a look-alike host.
  const embed = (requestingUrl, topUrl, permission = 'fullscreen') => permissionAllowed({ permission, isMainFrame: false, requestingUrl, topUrl, directChildOfTop: true, source });
  assert.equal(embed('https://www.youtube.com/embed/abc', 'https://www.nytimes.com/2026/11/29/world/x.html'), true);
  assert.equal(embed('https://www.youtube-nocookie.com/embed/abc', 'https://www.nytimes.com/x'), true);
  assert.equal(embed('https://player.vimeo.com/video/1', 'https://www.nytimes.com/x'), true);
  assert.equal(embed('https://www.youtube.com/embed/abc', 'https://www.nytimes.com/x', 'clipboard-sanitized-write'), false);
  assert.equal(embed('https://www.youtube.com/embed/abc', 'https://evil.example/'), false);
  assert.equal(embed('https://www.youtube.com/embed/abc', undefined), false);
  assert.equal(embed('https://youtube.com.evil.example/embed', 'https://www.nytimes.com/x'), false);
  assert.equal(embed('http://www.youtube.com/embed/abc', 'https://www.nytimes.com/x'), false);
  assert.equal(embed('https://ads.doubleclick.net/frame', 'https://www.nytimes.com/x'), false);
  assert.equal(permissionAllowed({ permission: 'fullscreen', isMainFrame: true, requestingUrl: 'https://www.nytimes.com/', source: undefined }), false);
});

test('NM-23: site sessions use the helper for requests and checks, and page full screen shows the real host', () => {
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  const sessions = read('sessions.ts');
  assert.match(sessions, /const ask = \([^]*?=>\s*permissionAllowed\(/);
  assert.match(sessions, /setPermissionRequestHandler\(\(wc, permission, cb, details\) => cb\(ask\(/);
  assert.match(sessions, /setPermissionCheckHandler\(\(wc, permission, _origin, details\) => ask\(/);
  assert.doesNotMatch(sessions, /ALLOWED_PERMISSIONS/);
  const main = read('main.ts');
  assert.match(main, /'enter-html-full-screen', \(\) => showFullScreenNotice\(wc\)\)/);
  assert.match(main, /is full screen · press Esc to exit/);
  assert.match(main, /win\.on\('blur', leaveHtmlFullScreen\)/);
  const readme = require('node:fs').readFileSync(path.join(__dirname, '..', 'README.md'), 'utf8');
  assert.doesNotMatch(readme, /macOS asks for your Mac password/i);
  assert.doesNotMatch(readme, /Enter it and click/i);
  assert.match(readme, /password request shown inside a web page[^.]*is always fake/i);
});

test('NM-30: a video player nested inside an ad is refused; a direct-child player on the source\'s page is allowed', () => {
  const { permissionAllowed, VIDEO_EMBED_HOSTS } = dist('securityCore.js');
  const source = { hosts: ['nytimes.com'] };
  const top = 'https://www.nytimes.com/2026/11/29/world/x.html';
  const ask = (requestingUrl, directChildOfTop, src = source) => permissionAllowed({ permission: 'fullscreen', isMainFrame: false, requestingUrl, topUrl: top, directChildOfTop, source: src });
  assert.equal(ask('https://www.youtube.com/embed/abc', true), true, 'direct-child YouTube on own page');
  assert.equal(ask('https://www.youtube.com/embed/abc', false), false, 'YouTube nested in an ad iframe');
  assert.equal(ask('https://www.youtube.com/embed/abc', undefined), false, 'depth unknown');
  // Hosts that run any customer's player scripts are off the default list.
  for (const h of ['players.brightcove.net', 'jwplayer.com', 'jwplatform.com']) assert.ok(!VIDEO_EMBED_HOSTS.includes(h), h);
  assert.equal(ask('https://players.brightcove.net/666/default_default/index.html', true), false, 'Brightcove without a pinned account');
  assert.equal(ask('https://cdn.jwplayer.com/players/abc.html', true), false, 'JW Player without a pinned account');
  // A source can pin its own publisher account by exact origin + path prefix.
  const pinned = { hosts: ['nytimes.com'], videoEmbeds: ['https://players.brightcove.net/1234/'] };
  assert.equal(ask('https://players.brightcove.net/1234/default_default/index.html?videoId=1', true, pinned), true, 'pinned account');
  assert.equal(ask('https://players.brightcove.net/1234/default_default/index.html', false, pinned), false, 'pinned account, nested');
  assert.equal(ask('https://players.brightcove.net/666/default_default/index.html', true, pinned), false, 'another account');
  assert.equal(ask('https://players.brightcove.net/12345/x/index.html', true, pinned), false, 'account id prefix look-alike');
  assert.equal(ask('https://players.brightcove.net/1234/../666/index.html', true, pinned), false, 'dot-dot out of the account');
  assert.equal(ask('https://players.brightcove.net/1234%2f..%2f666/index.html', true, pinned), false, 'encoded slash');
  assert.equal(ask('http://players.brightcove.net/1234/x/index.html', true, pinned), false, 'http');
  assert.equal(ask('https://evil.players.brightcove.net/1234/x', true, pinned), false, 'subdomain');
  // A prefix that is a whole host (no account path) never counts.
  assert.equal(ask('https://players.brightcove.net/666/x', true, { hosts: ['nytimes.com'], videoEmbeds: ['https://players.brightcove.net/'] }), false, 'host-wide prefix');
  assert.equal(permissionAllowed({ permission: 'clipboard-sanitized-write', isMainFrame: false, requestingUrl: 'https://players.brightcove.net/1234/x', topUrl: top, directChildOfTop: true, source: pinned }), false, 'never the clipboard');
});

test('NM-30: site sessions only grant the video exception to a direct child of the top page', () => {
  const sessions = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'sessions.ts'), 'utf8');
  assert.match(sessions, /directChildOfTop: !isMainFrame && permission === 'fullscreen' && directChildOfTop\(wc, requestingUrl\)/);
  assert.match(sessions, /top\.frames\.some\(/);
  assert.match(sessions, /!top\.framesInSubtree\.some\(/);
});

test('NM-22: trailing-dot local names are refused as custom sources and feeds', () => {
  const fs = require('node:fs');
  const { sanitizeConfig, isPublicHttpUrl } = dist('configCore.js');
  const defaults = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'default-config.json'), 'utf8'));
  const c = sanitizeConfig(defaults, {
    ...structuredClone(defaults),
    sources: {
      enabled: [],
      custom: [
        { id: 'loopdot', name: 'A', homeUrl: 'https://localhost./' },
        { id: 'landot', name: 'B', homeUrl: 'https://router.lan./' },
        { id: 'localdot', name: 'C', homeUrl: 'https://printer.local./' },
        { id: 'xlocal', name: 'D', homeUrl: 'https://x.local./' },
        { id: 'feeddot', name: 'E', homeUrl: 'https://news.example.com./', rssUrl: 'https://localhost./rss' },
      ],
    },
  });
  assert.deepEqual(c.sources.custom.map((s) => s.id), ['feeddot'], 'a public name with a trailing dot is still fine');
  assert.equal(c.sources.custom[0].rssUrl, undefined, 'trailing-dot localhost feed dropped');
  assert.equal(isPublicHttpUrl('https://example.com../'), false);
});

test('NM-22: assertPublicHost refuses wildcard-DNS names that resolve to the Mac or the LAN', async () => {
  const { assertPublicHost } = dist('netGuard.js');
  const to = (...ips) => async () => ips.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  await assert.rejects(assertPublicHost('https://127.0.0.1.nip.io/', to('127.0.0.1')), /127\.0\.0\.1\.nip\.io: resolves to a private/);
  await assert.rejects(assertPublicHost('https://192-168-1-1.sslip.io/', to('192.168.1.1')), /private/);
  await assert.rejects(assertPublicHost('https://mixed.example/', to('93.184.215.14', '10.0.0.5')), /private/);
  await assert.rejects(assertPublicHost('https://v6.example/', to('::ffff:192.168.0.1')), /private/);
  await assert.rejects(assertPublicHost('https://ula.example/', to('fd00::1')), /private/);
  await assert.rejects(assertPublicHost('http://news.example.com/', to('93.184.215.14')), /not https/);
  await assert.rejects(assertPublicHost('https://localhost./', to('93.184.215.14')), /not a public host/);
  await assert.rejects(assertPublicHost('https://gone.example/', async () => { throw new Error('ENOTFOUND'); }), /private or local/);
  await assertPublicHost('https://news.example.com/', to('93.184.215.14', '2606:2800:21f:cb07:6820:80da:af6b:8b2c'));
  // The error never carries the path or query.
  await assert.rejects(assertPublicHost('https://127.0.0.1.nip.io/feed?token=secret', to('127.0.0.1')), (e) => !/token|secret|feed/.test(e.message));
});

test('NM-22: custom sources are DNS-checked before hidden checks and on every top-level page load', () => {
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  assert.match(read('watcher.ts'), /if \(source\.custom\) await assertPublicHost\(source\.homeUrl\)/);
  assert.match(read('sessions.ts'), /const custom = !!findSource\(getConfig\(\), id\)\?\.custom;/);
  assert.match(read('sessions.ts'), /resourceType === 'mainFrame' && custom\) \{\s*if \(blockedSources\.has\(id\)\) return callback\(\{ cancel: true \}\);\s*assertPublicHost\(details\.url, sessionLookup\(ses\)\)/);
});

const redirectingFetch = (routes) => {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    const to = routes[url];
    return to ? new Response(null, { status: 302, headers: { location: to } }) : new Response('<rss/>', { status: 200 });
  };
  return { fetch, calls };
};
const publicDns = async () => [{ address: '93.184.215.14', family: 4 }];

test('NM-24: feed redirects to loopback or the LAN are refused', async () => {
  const { fetchFollowingSafely } = dist('netGuard.js');
  for (const to of ['http://127.0.0.1/', 'https://192.168.1.1/', 'https://localhost./x']) {
    const { fetch } = redirectingFetch({ 'https://feeds.example.com/rss': to });
    await assert.rejects(fetchFollowingSafely('https://feeds.example.com/rss', { fetch, allowedHosts: ['example.com'], lookup: publicDns }), /refused|private|public/, to);
  }
  // On the feed's own site but resolving to the LAN (wildcard DNS): refused.
  const { fetch } = redirectingFetch({ 'https://feeds.example.com/rss': 'https://lan.example.com/rss' });
  await assert.rejects(
    fetchFollowingSafely('https://feeds.example.com/rss', { fetch, allowedHosts: [], lookup: async () => [{ address: '10.0.0.7', family: 4 }] }),
    /private/
  );
  // Another site: refused, even when public.
  const other = redirectingFetch({ 'https://feeds.example.com/rss': 'https://evil.example.net/rss' });
  await assert.rejects(fetchFollowingSafely('https://feeds.example.com/rss', { fetch: other.fetch, allowedHosts: ['example.com'], lookup: publicDns }), /another site/);
});

test('NM-24: a same-site redirect is followed without cookies, and a fourth hop is refused', async () => {
  const { fetchFollowingSafely } = dist('netGuard.js');
  const one = redirectingFetch({ 'https://feeds.example.com/rss': '/rss2' });
  const res = await fetchFollowingSafely('https://feeds.example.com/rss', { fetch: one.fetch, allowedHosts: [], lookup: publicDns });
  assert.equal(res.status, 200);
  assert.deepEqual(one.calls.map((c) => c.url), ['https://feeds.example.com/rss', 'https://feeds.example.com/rss2']);
  for (const c of one.calls) assert.deepEqual([c.init.redirect, c.init.credentials], ['manual', 'omit']);
  const chain = (n) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`https://feeds.example.com/${i}`, `https://feeds.example.com/${i + 1}`]));
  const three = redirectingFetch(chain(3));
  assert.equal((await fetchFollowingSafely('https://feeds.example.com/0', { fetch: three.fetch, allowedHosts: [], lookup: publicDns })).status, 200);
  const four = redirectingFetch(chain(4));
  await assert.rejects(fetchFollowingSafely('https://feeds.example.com/0', { fetch: four.fetch, allowedHosts: [], lookup: publicDns }), /too many redirects/);
  assert.equal(four.calls.length, 4, 'the fourth redirect target is never requested');
  const { siteOf } = dist('netGuard.js');
  assert.equal(siteOf('feeds.bbc.co.uk'), 'bbc.co.uk');
  assert.equal(siteOf('rss.nytimes.com'), 'nytimes.com');
});

test('NM-24: the RSS fallback fetches through the redirect checks, never ses.fetch with cookies', () => {
  const rss = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'rss.ts'), 'utf8');
  assert.doesNotMatch(rss, /ses\.fetch\(/);
  assert.match(rss, /fetchFollowingSafely\(feed,/);
  // One hop at a time on Node's own http(s), which has no access to the session's cookies (NM-29).
  assert.match(rss, /fetch: pinnedFetch\(/);
  assert.doesNotMatch(rss, /net\.request\(|session\.fetch\(/);
});

// ---------- NM-29: DNS rebinding ----------
// A stub resolver that answers public the first time and 127.0.0.1 every time after.
const rebindingLookup = () => {
  const l = (host, opts, cb) => {
    l.calls++;
    cb(null, l.calls === 1 ? [{ address: '93.184.215.14', family: 4 }] : [{ address: '127.0.0.1', family: 4 }]);
  };
  l.calls = 0;
  return l;
};
// A stand-in for https.request that records how the socket would resolve the host, then answers.
const recordingRequest = (seen) => (url, opts) => {
  const { EventEmitter } = require('node:events');
  const { Readable } = require('node:stream');
  const req = new EventEmitter();
  req.end = () => {
    opts.lookup(url.hostname, {}, (err, address, family) => seen.push({ address, family }));
    opts.lookup(url.hostname, { all: true }, (err, addrs) => seen.push(...addrs));
    const res = Readable.from([Buffer.from('<rss/>')]);
    Object.assign(res, { statusCode: 200, headers: { 'content-type': 'application/rss+xml' } });
    setImmediate(() => req.emit('response', res));
  };
  seen.opts = opts;
  return req;
};

test('NM-29: the pinned fetch connects only to the address it checked and never resolves again', async () => {
  const { pinnedFetch } = dist('netGuard.js');
  const lookup = rebindingLookup();
  const seen = [];
  const res = await pinnedFetch({ lookup, request: recordingRequest(seen) })('https://rebind.example/feed', { redirect: 'manual', credentials: 'omit' });
  assert.equal(await res.text(), '<rss/>');
  assert.equal(lookup.calls, 1, 'resolved exactly once');
  assert.deepEqual(seen.map((a) => a.address), ['93.184.215.14', '93.184.215.14'], 'socket uses the checked answer only');
  assert.equal(seen.opts.agent, false, 'no pooled socket from another lookup');
  assert.ok(!Object.keys(seen.opts.headers).some((h) => h.toLowerCase() === 'cookie'), 'no cookies');
});

test('NM-29: the pinned fetch refuses a private answer before connecting', async () => {
  const { pinnedFetch } = dist('netGuard.js');
  const https = require('node:https');
  const to = (...ips) => (host, opts, cb) => cb(null, ips.map((address) => ({ address, family: address.includes(':') ? 6 : 4 })));
  let requested = 0;
  const request = () => {
    requested++;
    throw new Error('should not connect');
  };
  const init = { redirect: 'manual', credentials: 'omit' };
  await assert.rejects(pinnedFetch({ lookup: to('127.0.0.1'), request })('https://rebind.example/feed', init), /rebind\.example: resolves to a private or local address/);
  await assert.rejects(pinnedFetch({ lookup: to('93.184.215.14', '10.0.0.5'), request })('https://mixed.example/', init), /private/);
  await assert.rejects(pinnedFetch({ lookup: to('::ffff:192.168.0.1'), request })('https://v6.example/', init), /private/);
  await assert.rejects(pinnedFetch({ request })('https://127.0.0.1/feed', init), /not a public host/);
  await assert.rejects(pinnedFetch({ request })('https://localhost./feed', init), /not a public host/);
  assert.equal(requested, 0);
  // With Node's real https.request: the refusal happens before any socket opens.
  let hits = 0;
  const srv = require('node:http').createServer((q, r) => { hits++; r.end('x'); }).listen(0, '127.0.0.1');
  await new Promise((r) => srv.on('listening', r));
  const port = srv.address().port;
  await assert.rejects(pinnedFetch({ lookup: to('127.0.0.1'), request: https.request })(`https://rebind.example:${port}/`, init), /private/);
  srv.close();
  assert.equal(hits, 0);
});

test('NM-29: a custom source whose page connects to a private address is stopped', () => {
  const { connectedToPrivateAddress } = dist('netGuard.js');
  for (const ip of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254', '::1', '[::1]', 'fd00::1', '::ffff:127.0.0.1', '100.64.0.1']) {
    assert.equal(connectedToPrivateAddress({ ip }), true, ip);
  }
  for (const d of [{ ip: '93.184.215.14' }, { ip: '2606:2800:21f:cb07:6820:80da:af6b:8b2c' }, {}, { ip: '' }]) {
    assert.equal(connectedToPrivateAddress(d), false, JSON.stringify(d));
  }
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  const sessions = read('sessions.ts');
  assert.match(sessions, /ses\.resolveHost\(host\)/);
  assert.match(sessions, /if \(custom\) \{\s*ses\.webRequest\.onHeadersReceived\([^]*?if \(connectedToPrivateAddress\(d[^)]*\)\) \{\s*blockSource\(id, d\);\s*return cb\(\{ cancel: true \}\);/);
  assert.match(sessions, /webContents\.fromId\(d\.webContentsId\)\?\.stop\(\)/);
  assert.match(sessions, /refreshSessions\(\) \{\s*blockedSources\.clear\(\);/);
  assert.match(read('watcher.ts'), /if \(isSourceBlocked\(source\.id\)\)/);
  // The theme proxy also connects only to the addresses it checked, without the session's cookies.
  const theme = read('theme.ts');
  assert.match(theme, /pinnedFetch\(\{ userAgent: e\.sender\.session\.getUserAgent\(\) \}\)\(url,/);
  assert.doesNotMatch(theme, /session\.fetch\(|resolvesToPublicIps/);
});

test('NM-25: the packaged app menu has no developer tools or reload, and every window turns dev tools off when packaged', () => {
  const { appMenuTemplate } = dist('menu.js');
  const roles = (items) => items.flatMap((i) => [i.role, ...(Array.isArray(i.submenu) ? roles(i.submenu) : [])]).filter(Boolean).map((r) => r.toLowerCase());
  const make = (isPackaged) => appMenuTemplate({ isPackaged, appName: 'News Monitor', openSettings() {}, about() {} });
  const packaged = make(true);
  for (const bad of ['toggledevtools', 'reload', 'forcereload']) assert.ok(!roles(packaged).includes(bad), bad);
  assert.ok(!packaged.some((m) => m.label === 'View'), 'no View menu');
  for (const r of ['hide', 'hideothers', 'quit', 'undo', 'redo', 'cut', 'copy', 'paste', 'selectall']) assert.ok(roles(packaged).includes(r), r);
  assert.ok(packaged[0].submenu.some((i) => i.label === 'Settings…' && i.accelerator === 'CommandOrControl+,'));
  assert.ok(roles(make(false)).includes('toggledevtools'), 'dev builds keep the View menu');

  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  const main = read('main.ts');
  assert.match(main, /Menu\.setApplicationMenu\(/);
  assert.equal((main.match(/webPreferences: \{/g) || []).length, (main.match(/devTools: !app\.isPackaged/g) || []).length, 'every window in main.ts');
  assert.match(read('pageLoader.ts'), /devTools: !app\.isPackaged/);
  assert.match(read('security.ts'), /POPUP_OPTIONS = \{[^]*?devTools: !app\??\.isPackaged/);
});

test('NM-27: URLs in log lines keep only origin and path', () => {
  const { redactUrl, redactUrls } = dist('netGuard.js');
  assert.equal(redactUrl('https://x.example/feed?token=abc#f'), 'https://x.example/feed');
  assert.equal(redactUrl('not a url'), '<invalid url>');
  assert.equal(redactUrl('https://user:pw@x.example/a'), 'https://x.example/a');
  assert.equal(
    redactUrls("Error: ERR_FAILED (-2) loading 'https://x.example/feed?token=abc' (see https://y.example/p?q=1)."),
    "Error: ERR_FAILED (-2) loading 'https://x.example/feed' (see https://y.example/p)."
  );
  const read = (f) => require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', f), 'utf8');
  assert.match(read('log.ts'), /\$\{redactUrls\(msg\)\}/, 'the log writer redacts every line');
  assert.match(read('rss.ts'), /RSS \$\{redactUrl\(feed\)\} failed/);
  assert.match(read('watcher.ts'), /Preview failed for \$\{redactUrl\(s\.url\)\}/);
});

test('NM-31: log redaction drops tokens in URL paths and in any scheme, and keeps normal paths', () => {
  const { redactUrl, redactUrls } = dist('netGuard.js');
  const path1 = redactUrl('https://feeds.example/private/SECRET5/rss');
  assert.doesNotMatch(path1, /SECRET5/);
  assert.equal(path1, 'https://feeds.example/private/…/rss');
  assert.doesNotMatch(redactUrls('feed wss://feeds.example/s?k=SECRET6 failed'), /SECRET6/);
  assert.equal(redactUrls('feed wss://feeds.example/s?k=SECRET6 failed'), 'feed wss://feeds.example/s failed');
  const line = redactUrls('failed: https://feeds.example/private/SECRET5/rss, wss://feeds.example/s?k=SECRET6.');
  assert.doesNotMatch(line, /SECRET5|SECRET6/);
  // Long, hex and base64-looking segments.
  for (const tok of ['0123456789abcdef0123', 'dGhpc2lzYXRva2VuMQ', 'a1b2c3d4e5f6', 'abcdefghijklmnopq']) {
    assert.doesNotMatch(redactUrl(`https://feeds.example/u/${tok}/rss`), new RegExp(tok), tok);
  }
  // Other schemes and opaque origins.
  assert.doesNotMatch(redactUrls('ftp://user:pw@files.example/k/SECRET7x/feed'), /SECRET7x|pw/);
  assert.equal(redactUrls('see file:///Users/someone/feed.xml'), 'see file:…');
  // Normal paths stay readable.
  for (const ok of ['https://feeds.example/section/world/rss', 'https://www.nytimes.com/2026/11/29/world/europe.html', 'https://feeds.example/rss.xml']) {
    assert.equal(redactUrl(ok), ok, ok);
  }
  assert.equal(redactUrls('GET https://feeds.example/section/world/rss?x=1 ok'), 'GET https://feeds.example/section/world/rss ok');
});

test('NM-28: a chunked body over the cap is refused while streaming, never buffered whole', async () => {
  const { readCappedBytes } = dist('netGuard.js');
  const CHUNK = 64 * 1024;
  const MAX = 5 * 1024 * 1024;
  let pulled = 0;
  const body = new ReadableStream(
    {
      pull(c) {
        if (pulled >= 6 * 1024 * 1024) return c.close();
        pulled += CHUNK;
        c.enqueue(new Uint8Array(CHUNK));
      },
    },
    { highWaterMark: 0 }
  );
  await assert.rejects(readCappedBytes(new Response(body), MAX), /too large/);
  assert.ok(pulled <= MAX + CHUNK, `read ${pulled} bytes, at most max + one chunk`);
  assert.equal((await readCappedBytes(new Response(new Uint8Array(1000)), MAX)).byteLength, 1000);
  await assert.rejects(readCappedBytes(new Response('x', { headers: { 'content-length': String(MAX + 1) } }), MAX), /too large/);
  const theme = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'theme.ts'), 'utf8');
  assert.doesNotMatch(theme, /arrayBuffer\(\)/);
  assert.match(theme, /readCappedBytes\(res, FETCH_MAX_BYTES\)/);
});

// ---------- NM-A02: client certificates ----------
test('NM-A02: a site that asks for a client certificate gets none', async () => {
  const m = await loadMain();
  try {
    const e = event();
    const answers = [];
    m.app.emit('select-client-certificate', e, null, 'https://attacker.example/', [{ subjectName: 'Work identity' }], (...a) => answers.push(a));
    assert.ok(e.defaultPrevented, 'Electron would otherwise send the first certificate');
    assert.deepEqual(answers.map((a) => a[0]), [undefined]);
  } finally {
    m.close();
  }
});

// ---------- NM-A04: native dialogs from pages ----------
test('NM-A04: alert(), confirm() and prompt() are off in tabs, popups, hidden checks and the full-screen notice', async () => {
  const m = await loadMain();
  try {
    const tab = await m.openTab('nyt');
    const view = m.state.views[0];
    assert.equal(view.options.webPreferences.disableDialogs, true, 'tab');
    assert.equal(m.dist('security.js').POPUP_OPTIONS.webPreferences.disableDialogs, true, 'sign-in popup');

    const known = new Set(m.state.windows);
    const added = () => {
      const w = m.state.windows.filter((x) => !known.has(x));
      w.forEach((x) => known.add(x));
      assert.equal(w.length, 1);
      return w[0];
    };
    tab.emit('enter-html-full-screen');
    assert.equal(added().options.webPreferences.disableDialogs, true, 'full-screen notice');

    const work = m.dist('pageLoader.js').runInHiddenPage('nyt', 'https://www.nytimes.com/', '1');
    const timedOut = assert.rejects(work, /timed out/);
    assert.equal(added().options.webPreferences.disableDialogs, true, 'hidden check');
    await m.fire(60_000); // its timeout
    await timedOut;
  } finally {
    m.close();
  }
});

// ---------- NM-A03: forced tab navigation and plain http ----------
test('NM-A03: a source URL is https, with no user name, password or odd port', () => {
  const { ownsUrl, tabUrl, PRESETS } = dist('sources/index.js');
  const { httpsUpgrade } = dist('securityCore.js');
  const nyt = PRESETS.find((p) => p.id === 'nyt');
  assert.ok(ownsUrl(nyt, 'https://cooking.nytimes.com/x'));
  for (const bad of ['http://www.nytimes.com/', 'https://u:p@www.nytimes.com/', 'https://u@www.nytimes.com/', 'https://www.nytimes.com:8443/', 'https://nytimes.com.attacker.example/', 'javascript:1', '']) {
    assert.equal(ownsUrl(nyt, bad), false, bad);
  }
  assert.equal(tabUrl(nyt, 'http://sub.nytimes.com/a?b=1#c'), 'https://sub.nytimes.com/a?b=1#c');
  for (const bad of ['http://attacker.example/', 'http://u:p@www.nytimes.com/', 'http://www.nytimes.com:8080/', 'ftp://www.nytimes.com/']) assert.equal(httpsUpgrade(bad, nyt.hosts), null, bad);
});

test('NM-A03: a page can send its tab somewhere only through a link the user clicked, always over https', async () => {
  const m = await loadMain();
  try {
    const wc = await m.openTab('nyt');
    const loads = () => wc.loads.splice(0);
    loads();
    const story = 'https://www.nytimes.com/2026/12/20/us/story.html';
    wc.windowOpen({ url: story });
    assert.deepEqual(loads(), [], 'no click, no load');
    assert.ok(m.logs.some((l) => l.includes('www.nytimes.com')) && !m.logs.some((l) => l.includes('story.html')), 'only the host is logged');

    m.click(wc, story);
    assert.equal(wc.windowOpen({ url: 'https://www.nytimes.com/other.html' }).action, 'deny');
    assert.deepEqual(loads(), [], 'another URL right after the click');
    assert.equal(wc.windowOpen({ url: story, disposition: 'background-tab' }).action, 'deny');
    assert.deepEqual(loads(), [story], 'the clicked link opens in the tab');
    wc.windowOpen({ url: story });
    assert.deepEqual(loads(), [], 'one click, one load');

    m.click(wc, 'http://sub.nytimes.com/a');
    wc.windowOpen({ url: 'http://sub.nytimes.com/a' });
    assert.deepEqual(loads(), ['https://sub.nytimes.com/a']);
    assert.deepEqual(m.state.opened, [], 'nothing went to the browser');
  } finally {
    m.close();
  }
});

test('NM-A03: http links, redirects, stories and restored tabs load over https, without looping', async () => {
  const m = await loadMain();
  try {
    let wc = await m.openTab('nyt');
    wc.loads.length = 0;
    const go = (type, url) => {
      const e = event({ url, isMainFrame: true });
      wc.emit(type, e, url);
      return e.defaultPrevented;
    };
    assert.ok(!go('will-navigate', 'https://www.nytimes.com/section/us'));
    assert.ok(go('will-navigate', 'http://sub.nytimes.com/x'), 'http never loads');
    await m.settle(3);
    assert.deepEqual(wc.loads, ['https://sub.nytimes.com/x']);
    for (let i = 0; i < 10; i++) assert.ok(go('will-redirect', 'http://sub.nytimes.com/x'));
    await m.settle(3);
    assert.equal(wc.loads.length, 3, 'a redirect loop stops');
    assert.ok(go('will-redirect', 'http://attacker.example/'));
    await m.settle(3);
    assert.equal(wc.loads.length, 3);
    assert.deepEqual(m.state.opened, []);

    await m.invoke('openStory', 'nyt', 'http://www.nytimes.com/old-story.html');
    assert.equal(wc.loads.at(-1), 'https://www.nytimes.com/old-story.html');

    for (const [last, restored] of [['http://www.nytimes.com/left-here', 'https://www.nytimes.com/left-here'], ['https://u:p@www.nytimes.com/', 'https://www.nytimes.com/'], ['http://attacker.example/', 'https://www.nytimes.com/']]) {
      wc.url = last;
      wc.emit('render-process-gone', {});
      assert.ok(wc.destroyed);
      wc = await m.openTab('nyt');
      assert.deepEqual(wc.loads, [restored]);
    }
  } finally {
    m.close();
  }
});

// ---------- NM-A01: sign-in popups ----------
const GOOGLE = 'https://accounts.google.com/o/oauth2/v2/auth?client_id=x';

/** Open a sign-in popup from the visible NYT tab, through the provider link the user clicked. */
async function signInPopup(m, url = GOOGLE) {
  const tab = m.state.views[0]?.webContents ?? (await m.openTab('nyt'));
  tab.url = 'https://www.nytimes.com/';
  m.click(tab, url);
  const { child } = m.openWindow(tab, url);
  assert.ok(child, 'the popup is allowed');
  const wc = child.webContents;
  return {
    child,
    start: (u) => wc.emit('did-start-navigation', event({ url: u, isMainFrame: true, isSameDocument: false })),
    commit: (u) => {
      wc.url = u;
      wc.emit('did-navigate', event(), u, 200, 'OK');
    },
    title: (t) => {
      const e = event();
      wc.emit('page-title-updated', e, t);
      assert.ok(e.defaultPrevented);
    },
    /** Every title the window had while someone could see it. */
    visibleTitles: () => child.titles.filter((t) => t.visible).map((t) => t.title),
  };
}

test('NM-A01: popup states: hidden until an allowed page commits, closed on anything else', () => {
  const { PopupGuard } = dist('securityCore.js');
  const nyt = ['nytimes.com'];
  const bad = ['about:blank', 'about:srcdoc', 'blob:https://www.nytimes.com/1', 'data:text/html,x', '', 'http://www.nytimes.com/', 'https://attacker.example/'];
  for (const url of bad) {
    const shown = new PopupGuard(nyt);
    assert.equal(shown.started(GOOGLE), 'ok');
    assert.equal(shown.committed(GOOGLE), 'show');
    assert.equal(shown.started(url), 'close', `start ${url}`);
    assert.equal(shown.committed(GOOGLE), 'close', 'closed stays closed');
    const g = new PopupGuard(nyt);
    g.committed(GOOGLE);
    assert.equal(g.committed(url), 'close', `commit ${url}`);
  }
  const first = new PopupGuard(nyt);
  assert.equal(first.started('about:blank'), 'ok');
  assert.equal(first.committed('about:blank'), 'ok', 'the first empty document, still hidden');
  assert.equal(first.state, 'waiting');
  assert.equal(first.committed('about:blank'), 'close', 'only once');
  for (const url of bad.filter((u) => u && u !== 'about:blank')) assert.equal(new PopupGuard(nyt).committed(url), 'close', url);
  assert.equal(new PopupGuard(nyt).timedOut(), 'close');
  const ok = new PopupGuard(nyt);
  ok.committed(GOOGLE);
  assert.equal(ok.timedOut(), 'ok');
});

test('NM-A01: a popup stays hidden and never looks trusted until the provider commits', async () => {
  const m = await loadMain();
  try {
    const p = await signInPopup(m);
    assert.equal(p.child.options.show, false);
    assert.equal(p.child.options.frame, true, 'a page can\'t ask for a window without a title bar');
    p.start(GOOGLE);
    p.title('accounts.google.com - Sign in');
    assert.equal(p.child.visible, false);
    assert.doesNotMatch(p.child.title, /google|🔒|^Sign in$/i);
    p.commit(GOOGLE);
    assert.equal(p.child.visible, true);
    assert.equal(p.child.title, '🔒 accounts.google.com');
    p.title('Your bank');
    assert.equal(p.child.title, '🔒 accounts.google.com');

    p.start('about:blank');
    p.commit('about:blank');
    await m.settle(3);
    assert.ok(p.child.destroyed, 'about:blank after Google closes the window');
    assert.deepEqual([...new Set(p.visibleTitles())], ['🔒 accounts.google.com']);

    const q = await signInPopup(m);
    q.commit(GOOGLE);
    q.commit('about:blank'); // even if only the commit is seen
    assert.equal(q.child.visible, false);
    await m.settle(3);
    assert.ok(q.child.destroyed);
  } finally {
    m.close();
  }
});

test('NM-A01: a popup that never loads an allowed page is destroyed after 15 seconds', async () => {
  const m = await loadMain();
  try {
    const p = await signInPopup(m);
    p.title('Google'); // document.write into the first empty document
    await m.fire(15_000);
    assert.ok(p.child.destroyed);
    assert.deepEqual(p.visibleTitles(), []);
    const q = await signInPopup(m);
    q.commit(GOOGLE);
    await m.fire(15_000);
    assert.ok(!q.child.destroyed, 'a working sign-in is left alone');
  } finally {
    m.close();
  }
});

test('NM-A01: Google, Apple, Facebook and Microsoft sign-in still shows and returns to the source', async () => {
  const m = await loadMain();
  try {
    const flows = [
      [GOOGLE, 'https://accounts.google.com/signin/v2/challenge/pwd', 'https://accounts.youtube.com/accounts/SetSID'],
      ['https://appleid.apple.com/auth/authorize?client_id=x', 'https://idmsa.apple.com/appleauth'],
      ['https://www.facebook.com/v19.0/dialog/oauth?client_id=x', 'https://www.facebook.com/login.php', 'https://www.facebook.com/checkpoint/'],
      ['https://login.microsoftonline.com/common/oauth2/v2.0/authorize', 'https://login.live.com/oauth20_authorize.srf'],
    ];
    for (const flow of flows) {
      const p = await signInPopup(m, flow[0]);
      for (const url of [...flow, 'https://myaccount.nytimes.com/auth/callback?code=x']) {
        p.start(url);
        p.commit(url);
        assert.ok(p.child.visible, url);
        assert.equal(p.child.title, `🔒 ${new URL(url).hostname}`);
      }
      p.child.close(); // the callback page calls window.close()
      assert.ok(p.child.destroyed);
    }
  } finally {
    m.close();
  }
});

test('NM-A01: the confirmation dialog names the frame that asked, and an ad or unknown frame gets none', async () => {
  const m = await loadMain();
  try {
    const tab = await m.openTab('nyt');
    tab.url = 'https://www.nytimes.com/';
    const ask = (referrer) => {
      m.state.dialogs.length = 0;
      tab.emit('input-event', {}, { type: 'mouseDown' });
      return m.openWindow(tab, GOOGLE, { referrer }).child;
    };
    m.state.dialogAnswer = 1;
    for (const url of ['https://ads.attacker.example/frame', '', 'about:blank', 'http://www.nytimes.com/']) {
      assert.equal(ask({ url, policy: '' }), null, url);
      assert.equal(m.state.dialogs.length, 0, 'refused without asking');
    }
    assert.equal(ask(undefined), null);
    assert.ok(ask({ url: 'https://myaccount.nytimes.com/', policy: '' }));
    assert.match(m.state.dialogs[0].options.detail, /^myaccount\.nytimes\.com wants to open accounts\.google\.com/);
    m.state.dialogAnswer = 0;
    assert.equal(ask({ url: 'https://myaccount.nytimes.com/', policy: '' }), null, 'Cancel');
  } finally {
    m.close();
  }
});

// ---------- NM-A06: odd HTTP statuses ----------
/** A pinnedFetch whose checked host is public but whose request goes to a local test server. */
async function localFetch(handler, fn) {
  const http = require('node:http');
  const { pinnedFetch } = dist('netGuard.js');
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const lookup = (_h, _o, cb) => cb(null, [{ address: '93.184.215.14', family: 4 }]);
  const request = (_url, o) => http.request({ host: '127.0.0.1', port: server.address().port, method: 'GET', agent: false, signal: o.signal, headers: o.headers });
  try {
    await fn(() => pinnedFetch({ lookup, request })('https://feed.example/x', { redirect: 'manual', credentials: 'omit' }));
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
}

test('NM-A06: statuses 600 and 999 are a quick rejection, never an uncaught exception', async () => {
  const net = require('node:net');
  const { pinnedFetch } = dist('netGuard.js');
  const uncaught = [];
  const onUncaught = (e) => uncaught.push(e);
  process.on('uncaughtException', onUncaught);
  try {
    for (const status of [600, 999, 199]) {
      // A raw socket: Node's own server refuses to send some of these.
      const server = net.createServer((s) => s.on('error', () => {}).once('data', () => s.write(`HTTP/1.1 ${status} Odd\r\ncontent-type: text/plain\r\n\r\nbody`)));
      await new Promise((r) => server.listen(0, '127.0.0.1', r));
      const lookup = (_h, _o, cb) => cb(null, [{ address: '93.184.215.14', family: 4 }]);
      const request = (_u, o) => require('node:http').request({ host: '127.0.0.1', port: server.address().port, agent: false, signal: o.signal });
      const t = Date.now();
      const signal = AbortSignal.timeout(900);
      await assert.rejects(pinnedFetch({ lookup, request })('https://feed.example/x', { redirect: 'manual', credentials: 'omit', signal }), status === 199 ? undefined : /unexpected HTTP status/);
      assert.ok(Date.now() - t < 1000, `${status} rejects quickly`);
      await new Promise((r) => server.close(r));
    }
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(uncaught, []);
  } finally {
    process.removeListener('uncaughtException', onUncaught);
  }
});

test('NM-A06: 200, 304, 404, broken gzip and a cut connection behave as before', async () => {
  await localFetch((_q, r) => r.end('hello'), async (get) => assert.equal(await (await get()).text(), 'hello'));
  await localFetch((_q, r) => { r.statusCode = 304; r.end(); }, async (get) => assert.equal((await get()).status, 304));
  await localFetch((_q, r) => { r.statusCode = 404; r.end('no'); }, async (get) => {
    const res = await get();
    assert.equal(res.status, 404);
    assert.equal(await res.text(), 'no');
  });
  await localFetch((_q, r) => { r.setHeader('content-encoding', 'gzip'); r.end('not gzip'); }, async (get) => assert.rejects((await get()).text()));
  await localFetch((_q, r) => { r.setHeader('content-length', '100'); r.write('part'); setTimeout(() => r.destroy(), 20); }, async (get) => assert.rejects((await get()).text()));
});

test('NM-A06: an error nobody caught is one redacted log line, with no dialog', async () => {
  const before = new Set(process.listeners('uncaughtException'));
  const m = await loadMain();
  try {
    const mine = process.listeners('uncaughtException').filter((l) => !before.has(l));
    assert.equal(mine.length, 1);
    m.logs.length = 0;
    mine[0](new Error('boom at https://feed.example/a?token=SECRET\nsecond line'));
    assert.equal(m.logs.length, 1);
    assert.ok(!m.logs[0].includes('SECRET') && !m.logs[0].includes('\n'), m.logs[0]);
    assert.equal(m.state.dialogs.length, 0);
    assert.equal(process.listeners('unhandledRejection').length > 0, true);
  } finally {
    m.close();
  }
});

// ---------- NM-A10: unbounded stories ----------
test('NM-A10: oversized or malformed extraction results add nothing and never throw', () => {
  const { sanitizeExtraction } = dist('sources/sanitize.js');
  const { PRESETS } = dist('sources/index.js');
  const nyt = PRESETS.find((p) => p.id === 'nyt');
  const good = { headline: 'A perfectly normal headline', dek: 'Dek', url: 'https://www.nytimes.com/2026/12/20/us/a.html', position: 1, fontSize: 30, live: false, breaking: false, opinion: true };
  const clean = (h) => sanitizeExtraction({ headlines: h, login: { loggedIn: true, reason: 'x' } }, nyt).headlines;
  assert.deepEqual(clean([good]), [good], 'a normal headline is unchanged');
  assert.equal(clean(Array.from({ length: 60 }, (_, i) => ({ ...good, url: `https://www.nytimes.com/${i}/${'a'.repeat(100_000)}` }))).length, 0);
  assert.equal(clean(Array.from({ length: 5000 }, (_, i) => ({ ...good, url: good.url + i }))).length, nyt.maxHeadlines);
  for (const url of ['https://attacker.example/', 'javascript:alert(1)', 'https://u:p@www.nytimes.com/', 'https://www.nytimes.com:444/', 5, null, undefined, {}]) assert.deepEqual(clean([{ ...good, url }]), [], String(url));
  const [odd] = clean([{ ...good, headline: 'h'.repeat(9999), dek: { a: 1 }, position: NaN, fontSize: Infinity, live: 'yes', breaking: 1, opinion: null }]);
  assert.deepEqual(odd, { headline: 'h'.repeat(300), dek: '', url: good.url, position: 1, fontSize: 0, live: false, breaking: false, opinion: false });
  for (const bad of [null, undefined, 1, 'x', [], {}, { headlines: 'x' }, { headlines: { length: 1e9 } }, { headlines: [null, 1, 'x', [], {}] }, { login: 'x' }]) {
    assert.deepEqual(sanitizeExtraction(bad, nyt), { headlines: [], login: { loggedIn: null, reason: '' } });
  }
  assert.equal(sanitizeExtraction({ login: { loggedIn: false, reason: 'r'.repeat(500) } }, nyt).login.reason.length, 100);
});

test('NM-A10: a normal page from every preset comes through unchanged', () => {
  const { sanitizeExtraction } = dist('sources/sanitize.js');
  const { PRESETS } = dist('sources/index.js');
  for (const p of PRESETS) {
    const headlines = Array.from({ length: p.maxHeadlines }, (_, i) => ({ headline: `Headline number ${i} from the front page`, dek: i % 2 ? 'A dek' : '', url: `${new URL(p.homeUrl).origin}/2026/12/20/story-${i}`, position: i + 1, fontSize: 20, live: false, breaking: false, opinion: false }));
    const page = { headlines, login: { loggedIn: true, reason: 'found account menu' } };
    assert.deepEqual(sanitizeExtraction(page, p), page, p.id);
  }
});

test('NM-A10: the store keeps 5,000 stories per source and 20,000 in all, newest first, plus recent alerts', () => {
  const { limitStories } = dist('storeLimits.js');
  const DAY = 86_400_000;
  const start = 1_800_000_000_000;
  let stories = [];
  for (let check = 0; check < 500; check++) {
    const now = start + check * 600_000;
    for (let i = 0; i < 60; i++) stories.push({ id: `a:${check}-${i}`, sourceId: 'a', lastSeen: now, ...(check === 0 && i === 0 ? { alertedAt: now } : {}) });
    stories = limitStories(stories, now);
    assert.ok(stories.length <= 5000);
  }
  assert.equal(stories.length, 5000);
  assert.ok(stories.some((s) => s.id === 'a:0-0'), 'the story alerted this week stays');
  assert.ok(stories.some((s) => s.id === 'a:499-59') && !stories.some((s) => s.id === 'a:0-1'), 'the oldest went first');
  const many = Array.from({ length: 25_000 }, (_, i) => ({ id: String(i), sourceId: `s${i % 10}`, lastSeen: start + i }));
  const kept = limitStories(many, start + 25_000);
  assert.equal(kept.length, 20_000);
  assert.equal(kept[0].id, '5000');
  assert.equal(limitStories(kept, start + 25_000), kept, 'nothing to do: same array');
  assert.equal(limitStories(kept, start + 60 * DAY).length, 0, '45 days');
});

test('NM-A10: the alert log keeps 45 days', () => {
  const { limitAlertLog } = dist('storeLimits.js');
  const now = Date.parse('2026-12-28T00:00:00Z');
  const line = (time) => JSON.stringify({ time, headline: 'x' }) + '\n';
  const fresh = line('2026-12-27T00:00:00Z') + line('2026-11-15T00:00:00Z');
  assert.equal(limitAlertLog(fresh, now), fresh);
  assert.equal(limitAlertLog(line('2026-10-01T00:00:00Z') + 'broken\n' + fresh, now), fresh);
});

test('NM-A10: page and feed results are both checked before they reach the store', () => {
  const watcher = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'watcher.ts'), 'utf8');
  assert.match(watcher, /sanitizeExtraction\(raw, source\)/);
  assert.match(watcher, /sanitizeExtraction\(\{ headlines: await fetchRss\(source\) \}, source\)\.headlines/);
  assert.match(watcher, /t\.slice\(0, MAX_PREVIEW\)/);
});

// ---------- NM-A11: filter-list CSS ----------
test('NM-A11: only display:none rules from the filter lists reach a page', () => {
  const { hideOnlyCss, guardCosmeticRequest } = dist('adblockGuard.js');
  const out = (sel) => `${sel} { display: none !important; }`;
  const many = '.ad,\n#banner > div[class*="sponsor"],\n.sm\\:ad:not(.content):has(> a[href^="https://x.example/{a}"])';
  assert.equal(hideOnlyCss(`${many} { display: none !important; }`), out(many));
  for (const block of ['{display:none!important}', '{ display : none  ! important ; }', '{\nDISPLAY: NONE !IMPORTANT;\n}']) assert.equal(hideOnlyCss('.ad' + block), out('.ad'));
  const dropped = [
    'input[value^="a"]{background:url(https://attacker.example/a)}',
    'body::before{content:"Your session expired"}',
    'body::before{content:"x";display:none !important}',
    '.a{display:none !important;color:red}',
    '.a{display:none}',
    '.a{display:block !important}',
    '@import url(https://attacker.example/a.css);',
    '@import "https://attacker.example/a.css"; .a{display:none !important}',
    '@font-face{display:none !important}',
    '@media all{.a{display:none !important}}',
    '.a/* x */{display:none !important}',
    '.a{display:none !important/**/}',
    '.a[style*="url(x)"]{display:none !important}',
    '.a{display:none !important}}body{background:url(https://attacker.example/)}',
    '.a{display:none !important} .b{',
    '.a{{display:none !important}',
    '.a[x="}body{background:red}"',
    '.a[x="\n"]{display:none !important}',
    '.a:not({display:none !important}',
    '.a\\',
    '',
  ];
  for (const css of dropped) assert.equal(hideOnlyCss(css), '', css);
  for (const v of [null, undefined, 1, {}]) assert.equal(hideOnlyCss(v), '');
  // A bad rule doesn't take the good ones with it.
  assert.equal(hideOnlyCss('.a { display: none !important; }\n\n.b { color: red }\n\n.c { display: none !important; }'), out('.a') + '\n' + out('.c'));
  const t = Date.now();
  hideOnlyCss('.a['.repeat(500_000));
  hideOnlyCss('.a{display:none!important}'.repeat(100_000));
  assert.ok(Date.now() - t < 1000, 'linear time');

  const { e, css } = fakeCosmeticEvent('https://www.wsj.com/');
  guardCosmeticRequest(e).event.sender.insertCSS('input[value^="a"]{background:url(https://attacker.example/a)}');
  assert.deepEqual(css, [], 'nothing is inserted');
});

test('NM-A11: the blocker engine\'s own hiding rules survive, its custom styles don\'t', () => {
  const { hideOnlyCss } = dist('adblockGuard.js');
  const { FiltersEngine } = require('@ghostery/adblocker');
  const engine = FiltersEngine.parse('site.example##.ad-box\nsite.example##div[id^="promo"]\nsite.example##body:style(background: url(https://attacker.example/a) !important)');
  const { styles } = engine.getCosmeticsFilters({ url: 'https://site.example/', hostname: 'site.example', domain: 'site.example' });
  assert.match(styles, /attacker\.example/, 'the engine does emit custom styles');
  const safe = hideOnlyCss(styles);
  assert.ok(safe.includes('.ad-box') && safe.includes('div[id^="promo"]'));
  assert.ok(!safe.includes('attacker') && !safe.includes('background'));
});

// ---------- NM-A07: release file names ----------
test('NM-A07: a DMG left over from an older version is neither signed nor offered', () => {
  const fs = require('node:fs');
  const signer = require(path.join(__dirname, '..', 'scripts', 'sign-release.js'));
  const { dmgName } = dist('updateVerify.js');
  const { parseRelease } = dist('update.js');
  const version = require('../package.json').version;
  for (const arch of ['arm64', 'x64']) assert.equal(signer.dmgName('1.0.8', arch), dmgName('1.0.8', arch), 'both sides use the same name');
  assert.equal(dmgName('1.0.8', 'arm64'), 'News-Monitor-1.0.8-arm64.dmg');

  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'nm-sign-'));
  try {
    const good = path.join(dir, dmgName(version, 'arm64'));
    const stale = path.join(dir, 'News-Monitor-1.0.3-arm64.dmg');
    for (const f of [good, stale]) fs.writeFileSync(f, 'dmg');
    const key = testReleaseKey().privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    assert.throws(() => signer.main([good, stale], key), /Not a DMG of version .*1\.0\.3-arm64\.dmg.*Nothing was signed/);
    assert.deepEqual(fs.readdirSync(dir).filter((f) => f.endsWith('.sig')), []);
    // The right names get past this check (and stop at the key check, since this is a throwaway key).
    assert.throws(() => signer.main([good], key), /does not match the public key/);
    assert.doesNotThrow(() => signer.checkNames([good, path.join(dir, dmgName(version, 'x64'))], version));
    for (const n of [`News-Monitor-${version}-arm64 2.dmg`, `news-monitor-${version}-arm64.dmg`, `News-Monitor-${version}-ia32.dmg`]) assert.throws(() => signer.checkNames([n], version), /Not a DMG/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  const base = 'https://github.com/Jprdgza/news-monitor/releases/download/v1.0.8/';
  const rel = (...names) => ({ tag_name: 'v1.0.8', assets: names.flatMap((n) => [n, n + '.sig']).map((name) => ({ name, browser_download_url: base + name })) });
  assert.equal(parseRelease(rel('News-Monitor-1.0.3-arm64.dmg'), '1.0.7', 'arm64').fileName, undefined);
  assert.equal(parseRelease(rel('News-Monitor-1.0.3-arm64.dmg', 'News-Monitor-1.0.8-arm64.dmg'), '1.0.7', 'arm64').fileName, 'News-Monitor-1.0.8-arm64.dmg');
});

// ---------- NM-A09: TLS key log ----------
test('NM-A09: a packaged build refuses to start with SSLKEYLOGFILE set', () => {
  const { tlsKeyLogRequested } = dist('securityCore.js');
  assert.equal(tlsKeyLogRequested({ SSLKEYLOGFILE: '/tmp/keys.log' }), true);
  assert.equal(tlsKeyLogRequested({ SSLKEYLOGFILE: '' }), false);
  assert.equal(tlsKeyLogRequested({}), false);
  const src = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'security.ts'), 'utf8');
  const fn = src.slice(src.indexOf('function refuseUnexpectedSwitches'), src.indexOf('export function verifyOwnBundle'));
  assert.match(fn, /if \(!app\.isPackaged\) return;[\s\S]*tlsKeyLogRequested\(process\.env\)\) \{[\s\S]*app\.exit\(1\)/);
});

// ---------- NM-A08: launch signature check ----------
test('NM-A08: the launch check asks for this app\'s identifier and signing certificate when the build has one', () => {
  const { bundleCheckArgs } = dist('securityCore.js');
  const app = '/Applications/News Monitor.app';
  const certificate = 'A'.repeat(40);
  const identifier = 'local.newsmonitor.app';
  assert.deepEqual(bundleCheckArgs(app, { identifier, certificate }), ['--verify', '--deep', '--strict', `-R=identifier "${identifier}" and certificate leaf = H"${certificate}"`, app]);
  for (const none of [undefined, { identifier, certificate: '' }]) assert.deepEqual(bundleCheckArgs(app, none), ['--verify', '--deep', '--strict', app]);
  for (const bad of ['abc', 'A'.repeat(39) + '"', 'Z'.repeat(40)]) assert.throws(() => bundleCheckArgs(app, { identifier, certificate: bad }), /invalid signing pin/);
});

test('NM-A08: pass, fail, two timeouts and a missing codesign', async () => {
  const { checkBundle } = dist('securityCore.js');
  const run = async (...results) => {
    const limits = [];
    const r = await checkBundle(async (ms) => (limits.push(ms), results.shift()), () => {});
    return [r, limits.length, limits];
  };
  assert.deepEqual((await run('pass')).slice(0, 2), ['ok', 1]);
  assert.deepEqual((await run('fail')).slice(0, 2), ['changed', 1]);
  assert.deepEqual((await run('missing')).slice(0, 2), ['ok', 1]);
  assert.deepEqual((await run('timeout', 'pass')).slice(0, 2), ['ok', 2]);
  const [r, n, limits] = await run('timeout', 'timeout');
  assert.deepEqual([r, n], ['unchecked', 2]);
  assert.ok(limits[1] > limits[0], 'the retry gets longer');
});

test('NM-A08: the pin is written while packaging, never kept in the source', () => {
  const { pinSource } = require('../scripts/pin-signing.js');
  assert.equal(dist('signingPin.js').SIGNING_PIN.certificate, '', 'source and dev builds carry no pin');
  assert.equal(dist('signingPin.js').SIGNING_PIN.identifier, require('../package.json').build.appId);
  assert.equal(require('../package.json').build.beforePack, 'scripts/pin-signing.js');
  const load = (src) => { const m = { exports: {} }; new Function('exports', src)(m.exports); return m.exports.SIGNING_PIN; };
  assert.deepEqual(load(pinSource('local.newsmonitor.app', 'B'.repeat(40))), { identifier: 'local.newsmonitor.app', certificate: 'B'.repeat(40) });
  assert.deepEqual(load(pinSource('local.newsmonitor.app', null)).certificate, '');
  assert.throws(() => pinSource('x', 'not a hash'));
});

// ---------- NM-A18: more reserved ranges and local names ----------
test('NM-A18: newer reserved IPv6 ranges and company-network names are not public', () => {
  const { isPublicIp, isPublicHttpUrl } = dist('configCore.js');
  for (const bad of ['3fff::1', '3fff:fff:ffff::1', '2001:2::1', '2001:0002:0000::1', '2001:10::1', '2001:1f:1::1', '2001:20::1', '2001:2f:ffff::1', '2001:0db8::1', '2001::1', '2001:0:1::1', '2002:7f00:1::', '2001:zz::1', '1:2:3', '2001:1:1:1:1:1:1:1:1', '2600::1::2', '::ffff:7f00:1']) {
    assert.ok(!isPublicIp(bad), bad);
  }
  for (const ok of ['2606:4700::1111', '3fff:1000::1', '2001:2:1::1', '2001:30::1', '2001:4860:4860::8888', '2a00:1450:4001:0:0:0:0:1']) assert.ok(isPublicIp(ok), ok);
  for (const h of ['router.home.arpa', 'news.corp', 'wiki.intranet', 'nas.private', 'nas.private.']) assert.ok(!isPublicHttpUrl(`https://${h}/`), h);
  for (const h of ['corp.example.com', 'www.home-arpa.com', 'private.news']) assert.ok(isPublicHttpUrl(`https://${h}/`), h);
});

// ---------- NM-A12: clearing a source's data ----------
test('NM-A12: removing a custom source or signing out clears its session; turning a source off does not', async () => {
  const custom = [{ id: 'semafor', name: 'Semafor', homeUrl: 'https://www.semafor.com/' }];
  const m = await loadMain({ config: { sources: { enabled: ['nyt', 'semafor'], custom } } });
  try {
    const cleared = (id) => (m.state.sessions.get(`persist:${id}`)?.calls ?? []).filter(([c]) => c === 'clearStorageData' || c === 'clearCache').map(([c]) => c);
    const tab = await m.openTab('nyt');
    const cfg = await m.invoke('getConfig');
    await m.invoke('saveConfig', { ...cfg, sources: { enabled: [], custom } });
    assert.deepEqual([cleared('nyt'), cleared('semafor')], [[], []], 'turned off');
    await m.invoke('saveConfig', { ...cfg, sources: { enabled: ['nyt'], custom: [] } });
    assert.deepEqual(cleared('semafor'), ['clearStorageData', 'clearCache'], 'removed');
    assert.deepEqual(cleared('nyt'), []);

    m.state.dialogAnswer = 0;
    assert.equal(await m.invoke('clearSource', 'nyt'), false);
    assert.deepEqual(cleared('nyt'), [], 'Cancel');
    m.state.dialogAnswer = 1;
    assert.equal(await m.invoke('clearSource', 'nyt'), true);
    assert.deepEqual(cleared('nyt'), ['clearStorageData', 'clearCache']);
    assert.ok(tab.destroyed);
    assert.equal(await m.invoke('clearSource', '../other'), false);
    // Only the app's own page may ask.
    const outside = { sender: tab, senderFrame: { url: 'https://www.nytimes.com/' } };
    assert.equal(await m.electron.ipcMain.handlers.get('clearSource')(outside, 'nyt'), undefined);
    assert.equal(cleared('nyt').length, 2);
  } finally {
    m.close();
  }
});

// ---------- NM-A13, NM-A15: what the README promises ----------
test('NM-A13, NM-A15: the README is honest about storage and first installs', () => {
  const readme = require('node:fs').readFileSync(path.join(__dirname, '..', 'README.md'), 'utf8');
  assert.match(readme, /local storage, databases, cache\) are not encrypted/);
  assert.doesNotMatch(readme, /Once a release key is built in/);
  assert.doesNotMatch(readme, /xattr/, 'no shortcut around Gatekeeper');
  assert.match(readme, /shasum -a 256/);
  assert.equal((readme.match(/`[0-9a-f]{64}`/g) || []).length, 2, 'a sum for each DMG');
});

// ---------- NM-A16: the app's own pages come from app:// ----------
test('NM-A16: app:// serves only the fixed list of files, by their exact address', async () => {
  const fs = require('node:fs');
  const { appFile, isAppPage, serveApp, appUrl } = dist('appProtocol.js');
  const dir = path.join(__dirname, '..', 'dist', 'renderer');
  for (const f of fs.readdirSync(dir)) {
    assert.equal(appFile(appUrl(f)), f, 'every shipped UI file is listed');
    const res = await serveApp(appUrl(f), 'GET', dir);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), f.endsWith('.js') ? /^text\/javascript/ : f.endsWith('.css') ? /^text\/css/ : /^text\/html/);
    assert.equal(await res.text(), fs.readFileSync(path.join(dir, f), 'utf8'));
  }
  for (const bad of ['app://news-monitor/', 'app://news-monitor/../main/main.js', 'app://news-monitor/%2e%2e/main/main.js', 'app://news-monitor/index.html?x', 'app://news-monitor/index.html#x', 'app://news-monitor//index.html',
    'app://news-monitor/constructor', 'app://other/index.html', 'app://news-monitor.attacker.example/index.html', 'app://u@news-monitor/index.html', 'file:///index.html', 'https://attacker.example/index.html', '']) {
    assert.equal(appFile(bad), null, bad);
    assert.equal(isAppPage(bad), false, bad);
    assert.equal((await serveApp(bad, 'GET', dir)).status, 404, bad);
  }
  assert.equal((await serveApp(appUrl('index.html'), 'POST', dir)).status, 404);
  assert.equal(isAppPage(appUrl('styles.css')), false);
});

test('NM-A16: the window loads from app://, and IPC answers only that page', async () => {
  const m = await loadMain();
  try {
    assert.deepEqual(m.win.webContents.loads, ['app://news-monitor/index.html']);
    assert.deepEqual(m.electron.protocol.schemes, [{ scheme: 'app', privileges: { standard: true, secure: true } }], 'no fetch, CORS or CSP exceptions');
    assert.ok(m.electron.protocol.handlers.has('app'));
    assert.ok(await m.invoke('getState'));
    const ask = (url, sender = m.win.webContents) => m.electron.ipcMain.handlers.get('getState')({ sender, senderFrame: { url } });
    for (const url of ['file:///Applications/x/index.html', 'app://other/index.html', 'app://news-monitor/styles.css', 'https://attacker.example/']) assert.equal(ask(url), undefined, url);
    const tab = await m.openTab('nyt');
    assert.equal(ask('app://news-monitor/index.html', tab), undefined, 'another webContents');
    assert.doesNotMatch(require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'main.ts'), 'utf8'), /loadFile\(|file:\/\//);
  } finally {
    m.close();
  }
});
