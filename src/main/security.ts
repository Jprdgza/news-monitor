// Protecting the sign-in sessions stored for each source.
//
// Threats this covers (beyond the sandboxing in main.ts and sessions.ts):
// - Another program reading the cookie files: cookies are encrypted at rest with a key in the
//   macOS Keychain (the enableCookieEncryption fuse). migrateCookies() re-encrypts cookies that
//   were stored before encryption was turned on, then compacts the database so the old plain-text
//   copies don't linger in free pages.
// - Another program relaunching the app with a remote-debugging port, a proxy, certificate checks
//   turned off or any other Chromium switch that would expose every session: packaged builds accept
//   only the app's own flags and exit on anything else.
// - Phishing through popups: a page (or an ad inside it) opening a window that only looks like a
//   sign-in page. Popups are limited to a short list of identity providers, stay hidden until the
//   provider's page has loaded, and their title bar always shows the real host.
// - Losing a fresh login: cookies are flushed to disk after sign-in windows close, after
//   navigation, and before quitting.
import { app, type BrowserWindow, type Session } from 'electron';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { log } from './log';
import { bundleCheckArgs, checkBundle, cookieMigrationAfterFailure, DANGEROUS_SWITCHES, navigationAllowed, POPUP_TIMEOUT_MS, PopupGuard, tlsKeyLogRequested, unexpectedLaunchArg, type BundleCheck, type BundleRun } from './securityCore';
import { SIGNING_PIN } from './signingPin';

/**
 * Exit at once if a packaged build was started with anything but its own flags (NM-01), or with TLS key
 * logging on (NM-A09).
 * Call before anything else, so Chromium never acts on a proxy, certificate or debugging switch.
 */
export function refuseUnexpectedSwitches() {
  if (!app.isPackaged) return;
  const bad = unexpectedLaunchArg(process.argv.slice(1)) ?? DANGEROUS_SWITCHES.find((s) => app.commandLine.hasSwitch(s));
  if (bad !== undefined) {
    console.error('News Monitor only accepts --dry-run, --once, --check-sources and --test-notification.');
    app.exit(1);
  }
  if (tlsKeyLogRequested(process.env)) {
    console.error('News Monitor does not start with SSLKEYLOGFILE set: it would write the keys to your signed-in connections to a file.');
    app.exit(1);
  }
}

/**
 * Is the installed bundle still as signed, by the certificate this build was made with (NM-37, NM-A08)?
 * The app runs with library validation off (an ad hoc or self-signed build can't load Electron's
 * frameworks otherwise), and the installed copy is owned by the user. A packaged build checks its own
 * bundle with codesign before any site session opens; dev runs skip it.
 *
 * This catches accidents and simple tampering: a broken update, a swapped file, a bundle signed again by
 * someone else. It does not stop a determined program running as the user, which could replace this
 * check along with the rest of the app, or load before it.
 */
export function verifyOwnBundle(): Promise<BundleCheck> {
  if (!app.isPackaged || process.platform !== 'darwin') return Promise.resolve('ok');
  const bundle = path.resolve(process.execPath, '..', '..', '..');
  if (!SIGNING_PIN.certificate) log.info('This build has no signing certificate to check for (ad hoc signature)');
  const args = bundleCheckArgs(bundle, SIGNING_PIN);
  const run = (timeout: number) =>
    new Promise<BundleRun>((resolve) => {
      execFile('/usr/bin/codesign', args, { timeout }, (err) => {
        const e = err as (NodeJS.ErrnoException & { killed?: boolean; code?: number | string }) | null;
        if (!e) return resolve('pass');
        resolve(e.killed ? 'timeout' : typeof e.code === 'string' ? 'missing' : 'fail');
      });
    });
  return checkBundle(run, log.warn).then((r) => {
    if (r === 'changed') log.error('The app bundle no longer matches its signature');
    if (r === 'unchecked') log.error("The app's own signature couldn't be checked in time");
    return r;
  });
}

// The identity-provider list and the navigation rules live in securityCore.ts (pure, unit-tested).
export { isIdentityProvider } from './securityCore';

export const POPUP_OPTIONS = {
  width: 520,
  height: 720,
  // Hidden until the provider's own page has loaded (NM-A01); see PopupGuard and guardPopup.
  show: false,
  // Said out loud, so a page's window.open() features can't hide the title bar with the real host.
  frame: true,
  titleBarStyle: 'default' as const,
  transparent: false,
  fullscreen: false,
  kiosk: false,
  alwaysOnTop: false,
  minimizable: false,
  autoHideMenuBar: true,
  webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false, disableDialogs: true, spellcheck: false, devTools: !app?.isPackaged },
};

const OPENING = 'Opening sign-in…'; // only ever set while the window is hidden

/**
 * Show a sign-in popup only once an allowed page has committed in it, always titled with that page's
 * real host, and close it as soon as its main frame goes anywhere else (NM-33, NM-A01). Closing uses
 * destroy(), because a page's beforeunload handler could hold up close().
 */
export function guardPopup(child: BrowserWindow, hosts: readonly string[], onClosed: () => void) {
  const wc = child.webContents;
  const guard = new PopupGuard(hosts);
  let shownHost = '';
  let closing = false;
  const setTitle = () => child.setTitle(shownHost ? `🔒 ${shownHost}` : OPENING);
  const close = (url: string) => {
    if (closing || child.isDestroyed()) return;
    closing = true;
    let host = '';
    try {
      host = new URL(url).hostname;
    } catch {
      /* logged without a host */
    }
    log.info(`Closed a sign-in window that tried to go to ${host || 'another page'}`);
    child.hide();
    setImmediate(() => !child.isDestroyed() && child.destroy());
  };
  const refuse = (e: Electron.Event, url: string, isMainFrame: boolean) => {
    if (!isMainFrame || navigationAllowed({ url, kind: 'popup', sourceHosts: hosts })) return;
    e.preventDefault();
    guard.state = 'closed';
    close(url);
  };
  wc.on('will-navigate', (e) => refuse(e, e.url, true));
  wc.on('will-frame-navigate', (e) => refuse(e, e.url, e.isMainFrame));
  wc.on('will-redirect', (e) => refuse(e, e.url, e.isMainFrame));
  // about:blank and blob: documents commit without the events above.
  wc.on('did-start-navigation', (e) => {
    if (e.isMainFrame && !e.isSameDocument && guard.started(e.url) === 'close') close(e.url);
  });
  wc.on('did-navigate', (_e, url) => {
    const next = guard.committed(url);
    if (closing || next === 'close') return close(url);
    if (navigationAllowed({ url, kind: 'popup', sourceHosts: hosts })) shownHost = new URL(url).hostname;
    setTitle();
    if (next === 'show') child.show();
  });
  wc.on('page-title-updated', (e) => {
    e.preventDefault();
    setTitle();
  });
  setTitle();
  const timer = setTimeout(() => {
    if (guard.timedOut() !== 'close' || child.isDestroyed()) return;
    log.info('Closed a sign-in window that never loaded its page');
    child.destroy();
  }, POPUP_TIMEOUT_MS);
  child.on('closed', () => {
    clearTimeout(timer);
    onClosed();
  });
}

/** Write cookies to disk now (Chromium otherwise batches writes for up to 30 seconds). */
export async function flushCookies(sessions: Session[], timeoutMs = 2000) {
  await Promise.race([
    Promise.allSettled(sessions.map((s) => s.cookies.flushStore())),
    new Promise((r) => setTimeout(r, timeoutMs)),
  ]);
}

// ---------- one-time re-encryption of cookies saved before encryption was enabled ----------

const ID = /^[a-z0-9][a-z0-9-]{0,40}$/;
const partitionsDir = () => path.join(app.getPath('userData'), 'Partitions');
const markerFile = () => path.join(app.getPath('userData'), 'data', 'cookie-encryption.json');
const backupDir = () => path.join(app.getPath('userData'), 'cookie-backup');

interface Marker {
  reencrypted?: boolean;
  compacted?: boolean;
  counts?: Record<string, number>;
  /** Launches whose check failed so far (NM-09). */
  attempts?: number;
}

function readMarker(): Marker {
  try {
    return JSON.parse(fs.readFileSync(markerFile(), 'utf8'));
  } catch {
    return {};
  }
}
function writeMarker(m: Marker) {
  fs.mkdirSync(path.dirname(markerFile()), { recursive: true });
  fs.writeFileSync(markerFile(), JSON.stringify(m), { mode: 0o600 });
}

function cookieDbs(): { id: string; file: string }[] {
  try {
    return fs
      .readdirSync(partitionsDir())
      .filter((id) => ID.test(id))
      .map((id) => ({ id, file: path.join(partitionsDir(), id, 'Cookies') }))
      .filter((d) => fs.existsSync(d.file));
  } catch {
    return [];
  }
}

function openDb(file: string) {
  // node:sqlite ships with the Node version inside Electron.
  const { DatabaseSync } = require('node:sqlite') as typeof import('node:sqlite');
  return new DatabaseSync(file);
}

function countRows(file: string): { total: number; plain: number } {
  const db = openDb(file);
  try {
    const row = db.prepare('SELECT count(*) AS total, sum(length(value) > 0) AS plain FROM cookies').get() as { total: number; plain: number | null };
    return { total: Number(row.total), plain: Number(row.plain ?? 0) };
  } finally {
    db.close();
  }
}

/**
 * Phase 1, before any session opens: if cookies were re-encrypted last run, check every
 * database has no plain-text values left, then VACUUM it so the old pages are gone too.
 * Also keeps a private backup of the cookie files before phase 2 runs for the first time.
 */
export function prepareCookieMigration() {
  if (!app.isPackaged) return; // the encryption fuse only exists in packaged builds
  const m = readMarker();
  if (m.compacted) return;
  const dbs = cookieDbs();
  if (!m.reencrypted) {
    // Backup in case the Keychain refuses access during the switch-over (removed once verified).
    if (!fs.existsSync(backupDir()) && dbs.length) {
      fs.mkdirSync(backupDir(), { recursive: true, mode: 0o700 });
      for (const d of dbs) fs.copyFileSync(d.file, path.join(backupDir(), `${d.id}.sqlite`));
      fs.chmodSync(backupDir(), 0o700);
    }
    return;
  }
  let ok = true;
  for (const d of dbs) {
    try {
      // Partitioned (third-party embed) cookies can't be rewritten through Electron's cookie
      // API. They are never sign-in sessions; drop the plain-text ones and sites set them again.
      const pre = openDb(d.file);
      try {
        pre.exec("DELETE FROM cookies WHERE length(value) > 0 AND top_frame_site_key != ''");
      } finally {
        pre.close();
      }
      const { total, plain } = countRows(d.file);
      const before = m.counts?.[d.id] ?? 0;
      if (plain > 0 || total < before * 0.8) {
        ok = false;
        log.warn(`Cookie re-encryption incomplete for ${d.id} (${plain} plain of ${total}, was ${before}); keeping backup`);
        continue;
      }
      const db = openDb(d.file);
      try {
        db.exec('VACUUM');
      } finally {
        db.close();
      }
      for (const extra of ['-journal', '-wal']) fs.rmSync(d.file + extra, { force: true });
    } catch (err) {
      ok = false;
      log.warn(`Could not verify cookies for ${d.id}: ${err}`);
    }
  }
  if (ok) {
    fs.rmSync(backupDir(), { recursive: true, force: true });
    writeMarker({ ...m, compacted: true });
    log.info('Sign-in cookies are encrypted at rest; plain-text copies removed');
    return;
  }
  const next = cookieMigrationAfterFailure(m.attempts);
  if (!next.giveUp) {
    writeMarker({ ...m, reencrypted: false, attempts: next.attempts }); // try again next launch
    return;
  }
  // Don't keep plain-text cookies around indefinitely (NM-09). Any cookie that still couldn't be
  // re-encrypted is dropped; at worst that signs you out of one site.
  for (const d of dbs) {
    try {
      const db = openDb(d.file);
      try {
        db.exec('DELETE FROM cookies WHERE length(value) > 0');
        db.exec('VACUUM');
      } finally {
        db.close();
      }
      for (const extra of ['-journal', '-wal']) fs.rmSync(d.file + extra, { force: true });
    } catch (err) {
      log.warn(`Could not clear plain-text cookies for ${d.id}: ${err}`);
    }
  }
  fs.rmSync(backupDir(), { recursive: true, force: true });
  writeMarker({ ...m, compacted: true, attempts: next.attempts });
  log.warn(`Cookie re-encryption didn't verify after ${next.attempts} launches; removed the plain-text backup and any plain-text cookies left. Sign in again if a source shows you signed out.`);
}

/** Phase 2, after sessions are ready: rewrite every cookie so Chromium stores it encrypted. */
export async function reencryptCookies(prepare: (id: string) => Session) {
  if (!app.isPackaged) return;
  const m = readMarker();
  if (m.reencrypted || m.compacted) return;
  const counts: Record<string, number> = {};
  for (const { id } of cookieDbs()) {
    const ses = prepare(id);
    const all = await ses.cookies.get({});
    counts[id] = all.filter((c) => !c.session).length; // session cookies aren't kept across launches
    let failed = 0;
    for (const c of all) {
      const host = (c.domain ?? '').replace(/^\./, '');
      if (!host) continue;
      try {
        await ses.cookies.set({
          url: `${c.secure ? 'https' : 'http'}://${host}${c.path || '/'}`,
          name: c.name,
          value: c.value,
          ...(c.hostOnly ? {} : { domain: c.domain }),
          path: c.path,
          secure: c.secure,
          httpOnly: c.httpOnly,
          ...(c.session ? {} : { expirationDate: c.expirationDate }),
          sameSite: c.sameSite,
        });
      } catch {
        failed++;
      }
    }
    await ses.cookies.flushStore();
    if (failed) log.warn(`Re-encrypting ${id}: ${failed} of ${all.length} cookies could not be rewritten`);
  }
  writeMarker({ reencrypted: true, counts });
  log.info('Re-encrypted saved sign-in cookies; old copies are cleaned up on next launch');
}
