// Per-source browser sessions: user agent, permissions, ad/tracker blocking, and the extra
// resource blocking that keeps background checks light.
//
// Ad blocking uses Ghostery's engine with the EasyList + EasyPrivacy based "ads and tracking"
// lists. The compiled engine is cached on disk and refreshed weekly.
import { app, ipcMain, session, webContents, type Session, type WebContents } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import { ElectronBlocker } from '@ghostery/adblocker-electron';
import { guardCosmeticRequest, NO_REMOTE_RESOURCES } from './adblockGuard';
import { getConfig } from './config';
import { log } from './log';
import { assertPublicHost, connectedToPrivateAddress, type Lookup } from './netGuard';
import { downloadAllowed, permissionAllowed } from './securityCore';
import { findSource, partitionFor } from './sources';
import { THEME_PRELOAD } from './theme';

/** webContents ids of hidden check windows: these skip images, media and fonts. */
export const lightweightContents = new Set<number>();

const CACHE_MAX_AGE = 7 * 86_400_000;

/**
 * Did the user just click a link to this download's URL in the tab's own top-level page? Set by
 * main.ts; uses up the report (NM-19, NM-32).
 */
let downloadGesture: (wc: WebContents, url: string) => boolean = () => false;
export function setDownloadGesture(fn: (wc: WebContents, url: string) => boolean) {
  downloadGesture = fn;
}

let blocker: ElectronBlocker | null = null;
let blockerLoading: Promise<void> | null = null;
const prepared = new Map<string, { preloadId?: string }>();

export function cleanUserAgent(ua: string): string {
  return ua.replace(/\sElectron\/\S+/, '').replace(/\snews-monitor\/\S+/i, '').replace(/\sNews Monitor\/\S+/i, '');
}

async function loadBlocker() {
  const cache = path.join(app.getPath('userData'), 'adblock-engine.bin');
  try {
    if (fs.existsSync(cache) && Date.now() - fs.statSync(cache).mtimeMs > CACHE_MAX_AGE) fs.unlinkSync(cache);
    blocker = await ElectronBlocker.fromPrebuiltAdsAndTracking(fetch, {
      path: cache,
      read: (p) => fs.promises.readFile(p),
      write: (p, buf) => fs.promises.writeFile(p, buf),
    });
    // Code from the downloaded resources.json (scriptlets and redirect payloads) never runs (NM-06).
    blocker.updateResources(NO_REMOTE_RESOURCES, 'news-monitor:no-remote-resources');
    // The preload script asks the main process for cosmetic filters through these channels.
    // Top frame only, URL from the frame, CSS only (NM-06, NM-11).
    ipcMain.handle('@ghostery/adblocker/inject-cosmetic-filters', (e, _url, msg) => {
      const safe = guardCosmeticRequest(e as never);
      return safe ? blocker!.onInjectCosmeticFilters(safe.event as never, safe.url, msg) : undefined;
    });
    ipcMain.handle('@ghostery/adblocker/is-mutation-observer-enabled', (e) => blocker!.onIsMutationObserverEnabled(e));
    log.info('Ad and tracker blocking ready');
  } catch (err) {
    log.warn(`Ad blocker unavailable (pages load normally): ${err}`);
  }
}

/** Start loading the blocker (once). Await it before the first check so it applies from the start. */
export function initBlocker(): Promise<void> {
  return (blockerLoading ??= loadBlocker());
}

/**
 * Custom sources whose pages connected to a private or local address (NM-29). They are skipped
 * until the settings change.
 */
const blockedSources = new Set<string>();
export const isSourceBlocked = (id: string) => blockedSources.has(id);

/** Resolve with the session's own resolver, which shares Chromium's host cache with the load that follows. */
const sessionLookup = (ses: Session): Lookup => (host) => ses.resolveHost(host).then((r) => r.endpoints);

function blockSource(id: string, d: { url: string; webContentsId?: number }) {
  if (d.webContentsId !== undefined) webContents.fromId(d.webContentsId)?.stop();
  if (blockedSources.has(id)) return;
  blockedSources.add(id);
  let host = '';
  try {
    host = new URL(d.url).hostname;
  } catch {
    /* ignore */
  }
  log.warn(`Blocked ${host || 'a page'}: connected to a private address. Skipping custom source ${id} until the settings change`);
}

const HEAVY_TYPES = new Set(['image', 'imageset', 'media', 'font', 'object']);

function attach(ses: Session, id: string) {
  const blockAds = getConfig().efficiency.blockAds && !!blocker;
  const images = getConfig().efficiency.loadImagesInChecks;
  const entry = prepared.get(id) ?? {};
  const custom = !!findSource(getConfig(), id)?.custom;

  // Electron allows one listener per webRequest event, so one handler does both jobs.
  ses.webRequest.onBeforeRequest({ urls: ['<all_urls>'] }, (details, callback) => {
    const go = () => {
      if (details.webContentsId !== undefined && lightweightContents.has(details.webContentsId)) {
        if (HEAVY_TYPES.has(details.resourceType) && !(images && details.resourceType.startsWith('image'))) return callback({ cancel: true });
      }
      if (blockAds) return blocker!.onBeforeRequest(details, callback);
      callback({});
    };
    // A custom source's pages (tab and hidden checks, redirects included) load only from hosts that
    // resolve to public addresses, checked again on every top-level load (NM-22) with the session's
    // own resolver (NM-29). A source caught connecting to a private address loads nothing more.
    if (details.resourceType === 'mainFrame' && custom) {
      if (blockedSources.has(id)) return callback({ cancel: true });
      assertPublicHost(details.url, sessionLookup(ses)).then(go, (err) => {
        log.info(`Blocked a page load for custom source ${id}: ${err instanceof Error ? err.message : 'not a public host'}`);
        callback({ cancel: true });
      });
      return;
    }
    go();
  });
  // A name can still rebind between the check and Chromium's own lookup, so a custom source's
  // response from a private or local address is cancelled before its body arrives, and the tab or
  // check is stopped (NM-29).
  // The ad blocker's own header hook is never used: for a `$csp=` filter it replaced the site's
  // Content-Security-Policy with a merged one whose first directives win, which could switch off the
  // site's script protection (NM-34). Responses keep their headers exactly as the site sent them.
  if (custom) {
    ses.webRequest.onHeadersReceived({ urls: ['<all_urls>'] }, (d, cb) => {
      if (connectedToPrivateAddress(d as { ip?: string })) {
        blockSource(id, d);
        return cb({ cancel: true });
      }
      cb({});
    });
  } else ses.webRequest.onHeadersReceived(null);

  if (blockAds && !entry.preloadId) {
    entry.preloadId = ses.registerPreloadScript({ type: 'frame', filePath: require.resolve('@ghostery/adblocker-electron-preload') });
  } else if (!blockAds && entry.preloadId) {
    ses.unregisterPreloadScript(entry.preloadId);
    entry.preloadId = undefined;
  }
  prepared.set(id, entry);
}

const originOf = (url: string) => {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
};

/**
 * Is the frame that asked (known only by its URL) a direct child of the tab's top page (NM-30)?
 * Permission details don't name the frame, so: some direct child has that origin, and no frame
 * deeper down does. A player inside an ad iframe, or the same player in both places, is refused.
 */
function directChildOfTop(wc: WebContents | null, requestingUrl: string): boolean {
  if (!wc || wc.isDestroyed()) return false;
  const origin = originOf(requestingUrl);
  if (!origin || origin === 'null') return false;
  const top = wc.mainFrame;
  const direct = new Set(top.frames.map((f) => f.frameTreeNodeId));
  if (!top.frames.some((f) => originOf(f.url) === origin)) return false;
  return !top.framesInSubtree.some((f) => f.frameTreeNodeId !== top.frameTreeNodeId && !direct.has(f.frameTreeNodeId) && originOf(f.url) === origin);
}

/**
 * No USB, HID, serial or Bluetooth device and no screen capture for any page (NM-42). Electron denies
 * most of these by default; these handlers make it explicit, so a future default can't open them.
 */
export function denyDevices(ses: Session) {
  ses.setDevicePermissionHandler(() => false);
  ses.setDisplayMediaRequestHandler((_req, cb) => cb(null));
  ses.on('select-hid-device', (e, _details, cb) => {
    e.preventDefault();
    cb(null);
  });
  ses.on('select-usb-device', (e, _details, cb) => {
    e.preventDefault();
    cb();
  });
  ses.on('select-serial-port', (e, _ports, _wc, cb) => {
    e.preventDefault();
    cb('');
  });
}

/** Set up (or refresh) the session for a source. Safe to call repeatedly. */
export function prepareSession(id: string): Session {
  const ses = session.fromPartition(partitionFor(id));
  if (!prepared.has(id)) {
    ses.setUserAgent(cleanUserAgent(ses.getUserAgent()));
    ses.setSpellCheckerEnabled(false);
    // News sites never need the camera, location or notification permission here. Full screen and
    // clipboard writes only for the source's own top-level page, never an ad iframe (NM-23).
    const source = () => findSource(getConfig(), id);
    // Known video players embedded in the source's own pages may go full screen too, when the
    // player is a direct child of the page and not nested inside an ad (NM-30).
    const topUrl = (wc: WebContents | null) => (wc && !wc.isDestroyed() ? wc.getURL() : '');
    const ask = (wc: WebContents | null, permission: string, isMainFrame: boolean, requestingUrl: string) =>
      permissionAllowed({
        permission,
        isMainFrame,
        requestingUrl,
        topUrl: topUrl(wc),
        directChildOfTop: !isMainFrame && permission === 'fullscreen' && directChildOfTop(wc, requestingUrl),
        source: source(),
      });
    ses.setPermissionRequestHandler((wc, permission, cb, details) => cb(ask(wc, permission, details.isMainFrame, details.requestingUrl ?? '')));
    ses.setPermissionCheckHandler((wc, permission, _origin, details) => ask(wc, permission, details.isMainFrame, details.requestingUrl ?? ''));
    denyDevices(ses);
    // Downloads only from a visible tab, right after the user clicked a link to that file in the
    // tab's own page (NM-19, NM-32). Without this, Electron shows a Save dialog for any download,
    // even one an ad starts in a hidden check window. The first URL of the chain is the link's.
    ses.on('will-download', (e, item, wc) => {
      const hidden = !wc || wc.isDestroyed() || lightweightContents.has(wc.id);
      const linkUrl = item.getURLChain()[0] ?? item.getURL();
      if (downloadAllowed({ hidden, gesture: !hidden && downloadGesture(wc, linkUrl) })) return;
      e.preventDefault();
      let host = '';
      try {
        host = new URL(item.getURL()).hostname;
      } catch {
        /* blob: or data: */
      }
      log.info(`Blocked a download${host ? ` from ${host}` : ''} that didn't follow a click in a visible tab`);
    });
    // Reading theme (does nothing outside visible tabs, or while the theme is off).
    ses.registerPreloadScript({ type: 'frame', filePath: THEME_PRELOAD });
    // Reports the user's own link clicks in the top page, for the link gate (NM-32).
    ses.registerPreloadScript({ type: 'frame', filePath: path.join(__dirname, 'linkPreload.js') });
    attach(ses, id);
  }
  return ses;
}

/**
 * Sign out of a source and delete everything its site stored on this Mac: cookies, local storage,
 * databases, service workers and cache (NM-A12).
 */
export async function clearSourceData(id: string): Promise<void> {
  const ses = session.fromPartition(partitionFor(id));
  await ses.clearStorageData();
  await ses.clearCache();
  await ses.cookies.flushStore();
}

/** Re-apply blocking settings to every prepared session (after the config changes). */
export function refreshSessions() {
  blockedSources.clear();
  for (const id of prepared.keys()) attach(session.fromPartition(partitionFor(id)), id);
}
