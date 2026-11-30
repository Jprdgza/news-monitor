// Regression tests for the security review findings (NM-xx ids match REPORT.md).
// Pure modules only (no Electron needed). Run: npm test
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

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
  safe.event.sender.insertCSS('.ad{display:none}', { cssOrigin: 'user' });
  assert.deepEqual(css, ['.ad{display:none}']);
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
test('NM-08: a page can only open its link in the browser right after a click, once per click', () => {
  const { ExternalOpenGate, GESTURE_INPUT_TYPES } = dist('securityCore.js');
  const gate = new ExternalOpenGate(2000);
  assert.equal(gate.allow(7, 1000), false, 'no click yet: an ad timer can\'t open anything');
  gate.noteGesture(7, 10_000);
  assert.equal(gate.allow(8, 10_100), false, 'a click in another page doesn\'t count');
  assert.equal(gate.allow(7, 10_500), true);
  assert.equal(gate.allow(7, 10_600), false, 'one click opens one link, not a burst');
  gate.noteGesture(7, 20_000);
  assert.equal(gate.allow(7, 22_500), false, 'too long after the click');
  gate.noteGesture(7, 30_000);
  gate.forget(7);
  assert.equal(gate.allow(7, 30_100), false);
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

// ---------- NM-13: fuses ----------
// grantFileProtocolExtraPrivileges stays at its default (on). Turned off, file:// can no longer read
// the app's own pages from app.asar: on macOS the window fails with ERR_FILE_NOT_FOUND and stays
// blank. Turning it off needs the UI served from a custom app:// protocol first.
test('NM-13: Electron fuses are all set to their locked-down values', () => {
  const fuses = require(path.join(__dirname, '..', 'package.json')).build.electronFuses;
  assert.deepEqual(fuses, {
    runAsNode: false,
    enableNodeOptionsEnvironmentVariable: false,
    enableNodeCliInspectArguments: false,
    onlyLoadAppFromAsar: true,
    enableCookieEncryption: true,
    enableEmbeddedAsarIntegrityValidation: true,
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
  assert.deepEqual(Object.keys(overrides).sort(), ['minimatch@^10.0.0', 'minimatch@^9.0.0']);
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
  const { ExternalOpenGate, identityPopupAllowed } = dist('securityCore.js');
  const { isIdentityProvider } = (() => {
    // security.js needs Electron; the host list is mirrored in a pure check here.
    const hosts = ['accounts.google.com', 'appleid.apple.com'];
    return { isIdentityProvider: (u) => hosts.includes(new URL(u).hostname) };
  })();
  const gate = new ExternalOpenGate(2000);
  const g = 'https://accounts.google.com/o/oauth2/v2/auth?client_id=x';
  assert.equal(identityPopupAllowed(isIdentityProvider(g), gate, 3, 1000), false, 'an ad timer can\'t pop up a consent screen');
  gate.noteGesture(3, 5000);
  assert.equal(identityPopupAllowed(isIdentityProvider('https://attacker.example/'), gate, 3, 5100), false);
  assert.equal(identityPopupAllowed(isIdentityProvider(g), gate, 3, 5200), true, 'a non-provider URL didn\'t use up the click');
  assert.equal(identityPopupAllowed(isIdentityProvider(g), gate, 3, 5300), false, 'one click, one popup');
  const main = require('node:fs').readFileSync(path.join(__dirname, '..', 'src', 'main', 'main.ts'), 'utf8');
  assert.doesNotMatch(main, /isIdentityProvider\(url\)\) return \{ action: 'allow'/, 'no open handler allows a sign-in popup without the click check');
  assert.equal((main.match(/return signInPopup\(/g) || []).length, 2, 'both open handlers go through signInPopup');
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
  if (!fs.existsSync(path.join(__dirname, '..', 'security-review'))) return; // a checkout without the review
  const push = (url) =>
    spawnSync('sh', [hook, 'public', url], { cwd: path.join(__dirname, '..'), input: `refs/heads/x ${head} refs/heads/x ${'0'.repeat(40)}\n`, encoding: 'utf8' }).status;
  for (const url of ['https://github.com/Jprdgza/news-monitor.git', 'git@github.com:JPRDGZA/News-Monitor.git', 'https://github.com/jprdgza/news-monitor/']) {
    assert.equal(push(url), 1, url);
  }
  assert.equal(push('https://github.com/Jprdgza/news-monitor-private.git'), 0);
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
  assert.match(sessions, /onHeadersReceived\([^]*?if \(custom && connectedToPrivateAddress\(d[^)]*\)\) \{\s*blockSource\(id, d\);\s*return cb\(\{ cancel: true \}\);/);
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
