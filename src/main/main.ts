// App entry point: window + browsing tabs, menu bar panel, login item, sleep/wake, IPC.
import { app, BrowserWindow, WebContentsView, Menu, Tray, ipcMain, nativeImage, powerMonitor, protocol, screen, session, shell, dialog } from 'electron';
import path from 'node:path';
import { APP_SCHEME, appUrl, isAppPage, serveApp } from './appProtocol';
import { getConfig, loadConfig, onConfigChange, openConfigFile, saveConfig, watchConfig, getDefaults } from './config';
import { isHttpUrl } from './configCore';
import { alertInbox, availableDays, dayDigest, dayKey, flaggedNow, markAlertsSeen, morningDigest, unseenAlertCount, whatsNew } from './digest';
import { log, openLogFile } from './log';
import { notify, setNotificationClickHandler } from './notify';
import { giveFeedback, resetPrefs } from './prefs';
import { cleanUserAgent, clearSourceData, denyDevices, initBlocker, prepareSession, refreshSessions, setDownloadGesture } from './sessions';
import { activeSources, allSources, findSource, ownsUrl, partitionFor, PRESETS, tabUrl, extractionScript } from './sources';
import { sanitizeExtraction } from './sources/sanitize';
import { runInHiddenPage } from './pageLoader';
import { store } from './store';
import { palette, pushTheme, registerThemeIpc, themedFor, themeOptions } from './theme';
import { Watcher } from './watcher';
import { appMenuTemplate } from './menu';
import { availableUpdate, downloadUpdate, runInstaller, runningFromDiskImage, startUpdateChecks } from './update';
import { askingHost, GESTURE_INPUT_TYPES, httpsUpgrade, identityPopupAllowed, LinkGate, navigationAllowed, RateLimit } from './securityCore';
import { flushCookies, guardPopup, isIdentityProvider, POPUP_OPTIONS, prepareCookieMigration, reencryptCookies, refuseUnexpectedSwitches, verifyOwnBundle } from './security';

refuseUnexpectedSwitches();

// The app's own pages (NM-A16): no fetch API, no CORS, no CSP bypass. Must be registered before `ready`.
protocol.registerSchemesAsPrivileged([{ scheme: APP_SCHEME, privileges: { standard: true, secure: true } }]);

// An error nobody caught gets one redacted log line. Electron's default is a dialog with the raw
// error, which a site could trigger over and over (NM-A06).
const logUncaught = (what: string) => (err: unknown) => {
  const text = err instanceof Error ? (err.stack ?? err.message) : String(err);
  log.error(`${what}: ${text.replace(/\s*\n\s*/g, ' | ').slice(0, 1000)}`);
};
process.on('uncaughtException', logUncaught('Unexpected error'));
process.on('unhandledRejection', logUncaught('Unhandled rejection'));

// Layout constants (must match styles.css).
const TOP_BAR = 48;
const STATUS_BAR = 26;
const SIDEBAR = 420;
const RESTORE_URL_MS = 30 * 60_000; // reopen a tab where you left it if it was unloaded recently

const args = process.argv.slice(1);
const DRY_RUN = args.includes('--dry-run');
const ONCE = args.includes('--once');
const CHECK_SOURCES = args.includes('--check-sources');

let win: BrowserWindow | null = null;
let popover: BrowserWindow | null = null;
let tray: Tray | null = null;
let quitting = false;
let activeTab = '';
let storiesVersion = 0; // bumped whenever stories change, so the UI knows to refresh
let configVersion = 0;
let hiddenSince = 0;

interface Tab {
  view: WebContentsView | null;
  lastUrl: string;
  lastActive: number;
  unloadedAt: number;
}
const tabs = new Map<string, Tab>();
const watcher = new Watcher();
// Opening anything outside the page (browser, sign-in popup, download) needs the user's own click on
// that link in the tab's top-level page (NM-08, NM-19, NM-20, NM-32).
const linkGate = new LinkGate();
setDownloadGesture((wc, url) => linkGate.allowUrl(wc.id, url, Date.now()));
watcher.dryRun = DRY_RUN;

// Debugging aid: run against a copy of the data folder so tests never touch your real history.
const DEV = !app.isPackaged;
if (DEV && process.env.NEWS_MONITOR_USER_DATA) app.setPath('userData', process.env.NEWS_MONITOR_USER_DATA);

// Opened from a downloaded DMG: offer to install or update instead of starting (see update.ts).
const INSTALLER = runningFromDiskImage();

// Only one copy may run: two processes sharing the same data files and sign-in sessions would corrupt them.
const gotLock = INSTALLER || app.requestSingleInstanceLock();
if (!gotLock) {
  console.log(
    ONCE || CHECK_SOURCES
      ? 'News Monitor is already running. Quit it from the menu bar first, or turn on Dry run in Settings and use "Run check now".'
      : 'News Monitor is already running; showing the existing window.'
  );
  app.exit(0);
}
app.on('second-instance', () => showWindow());

// No site ever gets a client certificate from the login Keychain (NM-A02). Without this handler
// Electron answers a certificate request with the first match, without asking.
app.on('select-client-certificate', (e, _wc, _url, _list, callback) => {
  e.preventDefault();
  callback();
});

// Defense in depth: no <webview> tags anywhere, and new windows only where we allow them.
app.on('web-contents-created', (_e, contents) => {
  contents.on('will-attach-webview', (e) => e.preventDefault());
  // No Bluetooth device picker for any page (NM-42).
  contents.on('select-bluetooth-device', (e, _devices, cb) => {
    e.preventDefault();
    cb('');
  });
  // Default for any page (sign-in popups included); site tabs and app windows set their own.
  // Remember mouse clicks, only to offer a confirmation dialog for a sign-in popup that a page opens
  // from script; key presses never count (NM-32).
  contents.on('input-event', (_e, input) => {
    if (GESTURE_INPUT_TYPES.has(input.type)) linkGate.noteClick(contents.id, Date.now());
  });
  const id = contents.id;
  contents.once('destroyed', () => linkGate.forget(id));
  contents.setWindowOpenHandler(({ url, referrer }) => {
    if (isIdentityProvider(url)) return signInPopup(contents, url, referrer?.url);
    if (/^https?:/i.test(url)) openExternalAfterGesture(contents, url);
    return { action: 'deny' };
  });
  contents.on('did-create-window', (child) => {
    const hosts = popupHostsFor(contents);
    const childId = child.webContents.id;
    popupHosts.set(childId, hosts);
    child.webContents.once('destroyed', () => popupHosts.delete(childId));
    guardPopup(child, hosts, () => void flushCookies([contents.session]));
  });
  // Pages may only navigate to web pages (no file:, custom app schemes, etc.).
  contents.on('will-navigate', (e, url) => {
    if (!/^https?:/i.test(url)) e.preventDefault();
  });
  contents.on('will-redirect', (e, url) => {
    if (!/^https?:/i.test(url)) e.preventDefault();
  });
});

/** Source hosts each open sign-in popup may return to (the opener tab's source). */
const popupHosts = new Map<number, readonly string[]>();

function popupHostsFor(opener: Electron.WebContents): readonly string[] {
  const id = tabSourceOf(opener);
  if (id) return findSource(getConfig(), id)?.hosts ?? [];
  return popupHosts.get(opener.id) ?? [];
}

/** The source whose visible tab this is, if any. */
function tabSourceOf(wc: Electron.WebContents): string | undefined {
  for (const [id, tab] of tabs) if (tab.view?.webContents === wc) return id;
  return undefined;
}

// Link reports from linkPreload.ts (NM-32). Only a site tab's own top-level page, on the source's
// own site, can report a link; a click in an iframe counts only inside an identity provider's frame.
ipcMain.on('nm-link:clicked', (e, href: unknown) => {
  const id = tabSourceOf(e.sender);
  const source = id ? findSource(getConfig(), id) : undefined;
  const frame = e.senderFrame;
  if (!source || !frame || typeof href !== 'string' || href.length > 4000) return;
  const top = frame.frameTreeNodeId === e.sender.mainFrame.frameTreeNodeId;
  if (!top || !ownsUrl(source, frame.url)) return;
  linkGate.noteLink(e.sender.id, href, true, Date.now());
});
ipcMain.on('nm-link:frame-click', (e) => {
  const frame = e.senderFrame;
  if (!tabSourceOf(e.sender) || !frame || frame.frameTreeNodeId === e.sender.mainFrame.frameTreeNodeId) return;
  if (!isIdentityProvider(frame.url)) return;
  linkGate.noteProviderClick(e.sender.id, new URL(frame.url).hostname, Date.now());
});

// Make sure a fresh sign-in is on disk before the app exits.
let cookiesFlushed = false;
app.on('will-quit', (e) => {
  if (cookiesFlushed || INSTALLER) return;
  e.preventDefault();
  cookiesFlushed = true;
  const sessions = [...tabs.keys()].map((id) => prepareSession(id));
  // On a later turn: with no sources the flush ends at once, and a quit from inside this event is ignored.
  void flushCookies(sessions).finally(() => setImmediate(() => app.quit()));
});

app.whenReady().then(async () => {
  if (!gotLock) return;
  // Our own menu, so the default one (Reload, Toggle Developer Tools) never ships (NM-25).
  Menu.setApplicationMenu(
    Menu.buildFromTemplate(
      appMenuTemplate({
        isPackaged: app.isPackaged,
        appName: app.name,
        about: showAbout,
        openSettings: () => {
          showWindow();
          win?.webContents.send('open-settings');
        },
      })
    )
  );
  if (INSTALLER) return runInstaller();
  // A modified bundle never gets to open the signed-in sessions or the Keychain cookie key (NM-37).
  const bundle = await verifyOwnBundle();
  if (bundle !== 'ok') {
    dialog.showMessageBoxSync({
      type: 'warning',
      buttons: ['Quit'],
      ...(bundle === 'changed'
        ? {
            message: "News Monitor's files have been changed since it was installed",
            detail:
              'Something modified the app on this Mac, so it won\'t open your sign-ins. Download News Monitor again from its GitHub releases page, install it over this copy, and check your Mac for software you didn\'t install.',
          }
        : {
            message: "News Monitor couldn't check its own files",
            detail: 'The check took too long, so it won\'t open your sign-ins yet. Your Mac may be very busy: open News Monitor again in a minute.',
          }),
    });
    app.exit(1);
    return;
  }
  // Only the default session, which the app's own windows use, knows app://. Site sessions don't.
  protocol.handle(APP_SCHEME, (req) => serveApp(req.url, req.method, path.join(__dirname, '..', 'renderer')));
  // The app's own windows use the default session and need no permissions at all (NM-14).
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, cb) => cb(false));
  session.defaultSession.setPermissionCheckHandler(() => false);
  denyDevices(session.defaultSession);
  // The app's own windows never download anything (NM-19).
  session.defaultSession.on('will-download', (e) => e.preventDefault());
  app.userAgentFallback = cleanUserAgent(app.userAgentFallback);
  loadConfig();
  prepareCookieMigration(); // before any session opens its cookie database
  store.load();
  watchConfig();
  registerThemeIpc(
    (wc) => {
      for (const [id, tab] of tabs) if (tab.view?.webContents === wc) return id;
      return undefined;
    },
    (id, url) => {
      const source = findSource(getConfig(), id);
      return !!source && ownsUrl(source, url);
    }
  );
  log.info(`News Monitor starting${DRY_RUN ? ' (dry run)' : ''}${ONCE ? ' (single check)' : ''}. userData: ${app.getPath('userData')}`);

  // Start at login only from /Applications (so a copy in a build folder never registers itself).
  if (app.isPackaged) app.setLoginItemSettings({ openAtLogin: app.isInApplicationsFolder() });

  const blockerReady = initBlocker().then(refreshSessions);

  if (CHECK_SOURCES) {
    await blockerReady;
    await checkSources();
    app.quit();
    return;
  }
  if (ONCE) {
    // Debug mode: run one check, wait for previews, print, quit. No window, no notifications.
    await blockerReady;
    watcher.on('previews-done', () => app.quit());
    watcher.runCheck('--once');
    return;
  }

  setNotificationClickHandler((sourceId, url, storyId) => openStory(sourceId, url, storyId));
  createTray();
  createWindow(!app.getLoginItemSettings().wasOpenedAtLogin);
  if (args.includes('--test-notification')) setTimeout(sendTestNotification, 3000);
  startUpdateChecks(
    () => getConfig().checkForUpdates,
    (u) => {
      pushState();
      notify({ title: `News Monitor ${u.version} is available`, body: 'Click to download it. Open the DMG and double-click News Monitor to update.', onClick: downloadUpdate });
    }
  );

  watcher.on('update', pushState);
  watcher.on('stories', () => {
    storiesVersion++;
    pushState();
  });
  watcher.on('alerts', updateBadges);
  onConfigChange(() => {
    configVersion++;
    refreshSessions();
    syncTabs();
    for (const [id, tab] of tabs) {
      if (!tab.view) continue;
      const themed = themedFor(getConfig(), id);
      tab.view.setBackgroundColor(themed ? palette(getConfig()).bg : '#ffffff');
      pushTheme(tab.view.webContents, getConfig(), id);
    }
    watcher.scheduleNext();
    pushState();
  });
  updateBadges();

  setInterval(sweepTabs, 60_000);
  if (process.env.NEWS_MONITOR_METRICS) startMetrics();

  await blockerReady;
  // One-time: cookies saved before encryption was enabled are rewritten encrypted.
  await reencryptCookies(prepareSession).catch((err) => log.warn(`Cookie re-encryption failed: ${err}`));
  if (DEV && process.env.NEWS_MONITOR_BENCH) return runBench();
  watcher.start();
  setTimeout(() => watcher.runCheck('startup'), 3000);

  powerMonitor.on('resume', () => {
    log.info('System woke from sleep, checking now');
    setTimeout(() => watcher.runCheck('wake'), 15_000); // give Wi-Fi a moment to reconnect
  });
  powerMonitor.on('lock-screen', () => {
    watcher.locked = true;
    watcher.scheduleNext();
  });
  powerMonitor.on('unlock-screen', () => {
    watcher.locked = false;
    const stale = Date.now() - (store.state.lastCheckAt ?? 0) > getConfig().polling.dayIntervalMinutes * 60_000;
    if (stale) void watcher.runCheck('unlock');
    else watcher.scheduleNext();
  });
  powerMonitor.on('on-battery', () => watcher.scheduleNext());
  powerMonitor.on('on-ac', () => watcher.scheduleNext());
});

app.on('before-quit', () => (quitting = true));
app.on('window-all-closed', () => {
  /* keep running in the menu bar */
});
app.on('activate', () => showWindow());

// ---------- window ----------
function createWindow(show: boolean) {
  const cfg = getConfig();
  win = new BrowserWindow({
    width: 1500,
    height: 950,
    minWidth: 1040,
    minHeight: 620,
    show: false,
    title: 'News Monitor',
    titleBarStyle: 'hiddenInset',
    trafficLightPosition: { x: 16, y: 17 },
    backgroundColor: cfg.theme.enabled && cfg.theme.themeApp ? palette(cfg).bg : '#16171a',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, spellcheck: false, devTools: !app.isPackaged },
  });
  lockDownAppContents(win);
  void win.loadURL(appUrl('index.html'));
  syncTabs();
  win.on('resize', layoutViews);
  win.on('blur', leaveHtmlFullScreen);

  win.on('close', (e) => {
    if (!quitting) {
      e.preventDefault();
      hideWindow();
    }
  });
  const onVisible = () => {
    hiddenSince = 0;
    if (activeTab) ensureView(activeTab);
    layoutViews();
  };
  win.on('show', () => {
    app.dock?.show();
    onVisible();
  });
  win.on('restore', onVisible);
  // macOS also sends 'hide' when the window is merely covered, including twice while it animates
  // into full screen. Leaving the Dock there would make the full-screen Space vanish and drop the
  // app from Cmd-Tab, so the Dock icon only goes away in hideWindow(), when the user closes it.
  win.on('hide', () => {
    hiddenSince = Date.now();
  });
  win.on('minimize', () => (hiddenSince = Date.now()));

  // Debug: NEWS_MONITOR_SNAPSHOT=/some/dir saves PNGs of the UI (each sidebar view) and the active tab after 25s.
  const snapDir = DEV ? process.env.NEWS_MONITOR_SNAPSHOT : undefined;
  if (snapDir) {
    setTimeout(async () => {
      const fs = await import('node:fs');
      const shot = async (name: string) => fs.writeFileSync(path.join(snapDir, `${name}.png`), (await win!.webContents.capturePage()).toPNG());
      await shot('ui');
      for (const sel of ['[data-mode="whatsnew"]', '[data-mode="morning"]', '#bell', '#gear']) {
        await win!.webContents.executeJavaScript(`document.querySelector('${sel}').click()`);
        await new Promise((r) => setTimeout(r, 1500));
        await shot(`ui-${sel.replace(/[^a-z]/g, '')}`);
      }
      const view = tabs.get(activeTab)?.view;
      if (view) fs.writeFileSync(path.join(snapDir, 'tab.png'), (await view.webContents.capturePage()).toPNG());
      log.info(`Saved debug snapshots to ${snapDir}`);
    }, 25_000);
  }

  if (show) win.once('ready-to-show', () => showWindow());
  else app.dock?.hide();
}

/** The app's own pages never navigate away or open windows. */
function lockDownAppContents(w: BrowserWindow) {
  w.webContents.on('will-navigate', (e) => e.preventDefault());
  w.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
}

/** Close to the menu bar. A full-screen window leaves full screen first, or its empty Space stays behind. */
function hideWindow() {
  if (!win) return;
  if (win.isFullScreen()) {
    win.once('leave-full-screen', () => setTimeout(hideWindow, 100));
    win.setFullScreen(false);
    return;
  }
  win.hide();
  app.dock?.hide();
}

function showWindow() {
  if (!win) return;
  app.dock?.show();
  win.show();
  win.focus();
  app.focus({ steal: true });
}

/** Make the tab list match the enabled sources. */
function syncTabs() {
  const active = activeSources(getConfig()).map((s) => s.id);
  for (const id of [...tabs.keys()]) {
    if (!active.includes(id)) {
      unloadView(id);
      tabs.delete(id);
    }
  }
  for (const id of active) if (!tabs.has(id)) tabs.set(id, { view: null, lastUrl: '', lastActive: 0, unloadedAt: 0 });
  if (!active.includes(activeTab)) activeTab = active[0] ?? '';
  if (activeTab && win?.isVisible()) ensureView(activeTab);
  layoutViews();
}

/** Create the browsing view for a tab if it isn't loaded. */
function ensureView(id: string) {
  const tab = tabs.get(id);
  const source = findSource(getConfig(), id);
  if (!tab || !source || !win || tab.view) return;
  prepareSession(id);
  // nodeIntegrationInSubFrames only runs the session preloads (theme, cosmetic ad filters) in
  // iframes too; pages stay sandboxed with no Node access. disableDialogs: a page's alert(),
  // confirm() and prompt() would otherwise look like the app's own native dialogs (NM-A04).
  const view = new WebContentsView({
    webPreferences: { partition: partitionFor(id), contextIsolation: true, sandbox: true, spellcheck: false, nodeIntegrationInSubFrames: true, disableDialogs: true, devTools: !app.isPackaged },
  });
  const cfg = getConfig();
  view.setBackgroundColor(themedFor(cfg, id) ? palette(cfg).bg : '#ffffff');
  const wc = view.webContents;
  wc.setWindowOpenHandler(({ url, referrer }) => handleNewWindow(id, url, wc, referrer?.url));
  // The tab stays on the source's own site (and identity-provider sign-in). Leaving it opens the
  // page in the browser instead, only if the user clicked that link in the top page (NM-32, NM-33).
  // A redirect off-site counts the click on the link that started the navigation.
  let navStart = '';
  wc.on('did-start-navigation', (e) => {
    if (e.isMainFrame && !e.isSameDocument) navStart = e.url;
  });
  // Plain http on the source's own site loads as https instead, a few times at most in case the site
  // keeps sending it back to http (NM-A03).
  const upgrades = new RateLimit(3, 10_000);
  const keepOnSite = (e: Electron.Event, url: string, clickedUrl: string) => {
    if (navigationAllowed({ url, kind: 'tab', sourceHosts: source.hosts })) return;
    e.preventDefault();
    const secure = httpsUpgrade(url, source.hosts);
    if (secure) {
      if (upgrades.allow(Date.now())) setImmediate(() => !wc.isDestroyed() && void wc.loadURL(secure).catch(() => {}));
      else log.info(`Stopped the ${source.short} tab: ${new URL(secure).hostname} keeps redirecting to plain http`);
      return;
    }
    if (/^https?:/i.test(url) && linkGate.allowUrl(wc.id, clickedUrl, Date.now())) {
      void shell.openExternal(url);
      return;
    }
    let host = '';
    try {
      host = new URL(url).hostname;
    } catch {
      /* logged without a host */
    }
    log.info(`Kept the ${source.short} tab from leaving for ${host || 'another page'}`);
  };
  wc.on('will-navigate', (e) => keepOnSite(e, e.url, e.url));
  wc.on('will-redirect', (e) => {
    if (e.isMainFrame) keepOnSite(e, e.url, navStart);
  });
  for (const ev of ['did-navigate', 'did-navigate-in-page', 'page-title-updated'] as const) {
    wc.on(ev as any, () => {
      tab.lastUrl = wc.getURL();
      pushState();
    });
  }
  // A sign-in usually ends in a redirect; get its cookies onto disk soon after.
  let flushTimer: NodeJS.Timeout | undefined;
  wc.on('did-navigate', () => {
    clearTimeout(flushTimer);
    flushTimer = setTimeout(() => void flushCookies([wc.session]), 5000);
  });
  // Full screen from the page (a video, say): a native strip names the real host, since the
  // toolbar label is hidden and the page could draw anything (NM-23).
  wc.on('enter-html-full-screen', () => showFullScreenNotice(wc));
  wc.on('leave-html-full-screen', () => hideFullScreenNotice(wc));
  wc.once('destroyed', () => hideFullScreenNotice(wc));
  wc.on('render-process-gone', () => {
    log.warn(`${source.short} tab crashed; it will reload when opened`);
    unloadView(id);
  });
  const recent = tab.lastUrl && Date.now() - tab.unloadedAt < RESTORE_URL_MS ? tabUrl(source, tab.lastUrl) : null;
  const restore = recent ?? source.homeUrl;
  wc.loadURL(restore).catch(() => {});
  tab.view = view;
  win.contentView.addChildView(view);
  layoutViews();
}

// ---------- full-screen notice (NM-23) ----------
let fsNotice: BrowserWindow | null = null;
let fsContents: Electron.WebContents | null = null;

const escapeHtml = (t: string) => t.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function showFullScreenNotice(wc: Electron.WebContents) {
  if (!win) return;
  let host = '';
  try {
    host = new URL(wc.getURL()).hostname;
  } catch {
    /* shown without a host */
  }
  hideFullScreenNotice(fsContents ?? wc);
  fsContents = wc;
  const width = 560;
  const height = 44;
  const html = `<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>html,body{margin:0;height:100%;background:transparent;overflow:hidden;font:13px -apple-system,system-ui,sans-serif;-webkit-user-select:none;cursor:default}
body{display:flex;align-items:center;justify-content:center}
div{background:rgba(28,28,30,.92);color:#fff;padding:7px 14px;border-radius:9px;box-shadow:0 2px 10px rgba(0,0,0,.35);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:530px}
b{font-weight:600}</style><div><b>${escapeHtml(host || 'This page')}</b> is full screen · press Esc to exit</div>`;
  const notice = new BrowserWindow({
    width,
    height,
    show: false,
    frame: false,
    transparent: true,
    hasShadow: false,
    resizable: false,
    movable: false,
    minimizable: false,
    maximizable: false,
    fullscreenable: false,
    focusable: false,
    skipTaskbar: true,
    type: 'panel',
    webPreferences: { sandbox: true, contextIsolation: true, javascript: false, disableDialogs: true, spellcheck: false, devTools: !app.isPackaged },
  });
  lockDownAppContents(notice);
  notice.setAlwaysOnTop(true, 'screen-saver');
  notice.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true, skipTransformProcessType: true });
  notice.setIgnoreMouseEvents(true);
  const area = screen.getDisplayMatching(win.getBounds()).bounds;
  notice.setPosition(Math.round(area.x + (area.width - width) / 2), area.y + 10, false);
  notice.once('ready-to-show', () => {
    if (fsNotice === notice && !notice.isDestroyed()) notice.showInactive();
  });
  void notice.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html)).catch(() => {});
  fsNotice = notice;
}

function hideFullScreenNotice(wc: Electron.WebContents) {
  if (fsContents !== wc) return;
  fsContents = null;
  if (fsNotice && !fsNotice.isDestroyed()) fsNotice.destroy();
  fsNotice = null;
}

/** Leave page full screen when the user switches away, so a page can't sit full screen in the background (NM-23). */
function leaveHtmlFullScreen() {
  const wc = fsContents;
  if (!wc || wc.isDestroyed()) return;
  // An isolated world, so the page can't replace exitFullscreen(). Only the page's full screen ends;
  // a window the user made full screen themself stays that way.
  wc.executeJavaScriptInIsolatedWorld(1067, [{ code: 'document.fullscreenElement ? document.exitFullscreen().then(() => true) : false' }])
    .catch(() => false)
    .then((ok) => {
      if (!ok && fsContents === wc && win?.isFullScreen()) win.setFullScreen(false);
    });
}

function unloadView(id: string) {
  const tab = tabs.get(id);
  if (!tab?.view) return;
  const view = tab.view;
  tab.lastUrl = view.webContents.getURL() || tab.lastUrl;
  tab.unloadedAt = Date.now();
  tab.view = null;
  win?.contentView.removeChildView(view);
  view.webContents.close();
}

/**
 * Free memory and CPU: when the window has been hidden for a while, unload every tab;
 * while it's open, unload tabs you haven't looked at for a while (min 5 minutes).
 */
function sweepTabs() {
  const minutes = getConfig().efficiency.unloadTabsAfterMinutes;
  if (!minutes) return; // 0 = keep tabs loaded
  const now = Date.now();
  const hidden = !win?.isVisible();
  let changed = false;
  for (const [id, tab] of tabs) {
    if (!tab.view) continue;
    const expired = hidden
      ? now - hiddenSince >= minutes * 60_000
      : id !== activeTab && now - tab.lastActive >= Math.max(5, minutes) * 60_000;
    if (expired) {
      log.info(`Unloaded ${id} tab to save memory`);
      unloadView(id);
      changed = true;
    }
  }
  if (changed) pushState();
}

/** Close a source's tab, then delete its sign-in and site data (NM-A12). Resolves false if that failed. */
async function signOutOf(id: string): Promise<boolean> {
  unloadView(id); // first, so the page can't write its cookies back
  const tab = tabs.get(id);
  if (tab) tab.lastUrl = '';
  let ok = true;
  try {
    await clearSourceData(id);
    log.info(`Signed out of ${id} and cleared its data`);
  } catch (err) {
    ok = false;
    log.warn(`Could not clear the data of ${id}: ${err}`);
  }
  delete store.state.login[id]; // so the next check doesn't report an expired session
  store.saveState();
  if (id === activeTab && win?.isVisible()) ensureView(id);
  pushState();
  return ok;
}

function layoutViews() {
  if (!win) return;
  const [w, h] = win.getContentSize();
  for (const [id, tab] of tabs) {
    if (!tab.view) continue;
    tab.view.setBounds({ x: 0, y: TOP_BAR, width: w - SIDEBAR, height: h - TOP_BAR - STATUS_BAR });
    tab.view.setVisible(id === activeTab);
  }
}

function selectTab(id: string) {
  if (!tabs.has(id)) return;
  const prev = tabs.get(activeTab);
  if (prev) prev.lastActive = Date.now();
  activeTab = id;
  tabs.get(id)!.lastActive = Date.now();
  ensureView(id);
  layoutViews();
  pushState();
}

function openStory(sourceId: string, url: string, storyId?: string) {
  if (storyId) {
    const s = store.byId(storyId);
    if (s) giveFeedback(s, 'open');
  }
  const source = findSource(getConfig(), sourceId);
  if (!sourceId) return showWindow(); // e.g. the "N more stories" notification
  // Disabled sources and unexpected URLs open in your browser instead.
  if (!tabs.has(sourceId) || !source) {
    if (isHttpUrl(url)) shell.openExternal(url);
    return;
  }
  showWindow();
  selectTab(sourceId);
  const target = url ? tabUrl(source, url) : null;
  if (target) tabs.get(sourceId)!.view?.webContents.loadURL(target).catch(() => {});
}

/**
 * Send a page's link to the default browser only when the user just clicked that very link in the
 * tab's top-level page (NM-08, NM-32). A click elsewhere in the tab doesn't let an ad open anything.
 */
function openExternalAfterGesture(wc: Electron.WebContents, url: string) {
  if (linkGate.allowUrl(wc.id, url, Date.now())) {
    void shell.openExternal(url);
  } else {
    let host = '';
    try {
      host = new URL(url).hostname;
    } catch {
      /* logged without a host */
    }
    log.info(`Blocked a page from opening ${host || 'a link'} in your browser without a click on that link`);
  }
}

/**
 * A sign-in popup opens for a provider link the user clicked in the top page, or a click in the
 * provider's own button frame (NM-20, NM-32). A page that opens the popup from its own script right
 * after a click (no matching link) gets a native dialog naming both real hosts, Cancel by default.
 * The dialog names the frame that asked, not the tab's page, and a frame that isn't the source's own
 * page (an ad) or hides who it is gets no dialog at all (NM-A01).
 */
function signInPopup(wc: Electron.WebContents, url: string, referrer: string | undefined): Electron.WindowOpenHandlerResponse {
  const now = Date.now();
  const allow = { action: 'allow', overrideBrowserWindowOptions: POPUP_OPTIONS } as const;
  if (identityPopupAllowed(isIdentityProvider(url), linkGate, wc.id, url, now)) return allow;
  const provider = new URL(url).hostname;
  const page = askingHost(referrer, popupHostsFor(wc));
  if (page && linkGate.recentClick(wc.id, now)) {
    const options: Electron.MessageBoxSyncOptions = {
      type: 'question',
      buttons: ['Cancel', 'Open sign-in window'],
      defaultId: 0,
      cancelId: 0,
      message: `Open a sign-in window for ${provider}?`,
      detail: `${page} wants to open ${provider} to sign you in. Only continue if you just clicked a sign-in button on ${page}.`,
    };
    const choice = win && !win.isDestroyed() ? dialog.showMessageBoxSync(win, options) : dialog.showMessageBoxSync(options);
    if (choice === 1) return allow;
  }
  log.info(`Blocked a sign-in popup to ${provider} that didn't follow a click on a sign-in link`);
  return { action: 'deny' };
}

/**
 * Links that open a new window: a source's own links load in its tab over https, sign-in popups are
 * allowed, the rest go to the browser. Each needs the user's click on that exact link: before, any
 * ad's window.open() could send the tab to a page of its choosing on the source's site (NM-A03).
 */
function handleNewWindow(sourceId: string, url: string, wc: Electron.WebContents, referrer: string | undefined): Electron.WindowOpenHandlerResponse {
  let host = '';
  let protocol = '';
  try {
    const u = new URL(url);
    host = u.hostname;
    protocol = u.protocol;
  } catch {
    /* about:blank etc. */
  }
  const source = findSource(getConfig(), sourceId);
  // Third-party sign-in (Google, Apple, …) opens as a popup whose title shows the real host.
  // Anything else, including blank windows a page could fill with a fake form, never opens here.
  if (isIdentityProvider(url)) return signInPopup(wc, url, referrer);
  if (!host) return { action: 'deny' };
  const target = source ? tabUrl(source, url) : null;
  if (target) {
    if (linkGate.allowUrl(wc.id, url, Date.now())) tabs.get(sourceId)?.view?.webContents.loadURL(target).catch(() => {});
    else log.info(`Kept a page from sending its tab to ${host} without a click on that link`);
    return { action: 'deny' };
  }
  if (protocol === 'https:' || protocol === 'http:') openExternalAfterGesture(wc, url);
  return { action: 'deny' };
}

// ---------- state for the renderer ----------
function pushState() {
  const s = buildState();
  if (win && !win.isDestroyed()) win.webContents.send('state', s);
  if (popover && !popover.isDestroyed() && popover.isVisible()) popover.webContents.send('state', s);
}

function buildState() {
  const cfg = getConfig();
  const sources = activeSources(cfg);
  return {
    activeTab,
    tabs: sources.map((s) => {
      const wc = tabs.get(s.id)?.view?.webContents;
      return {
        id: s.id,
        name: s.name,
        short: s.short,
        color: s.color,
        requiresLogin: s.requiresLogin,
        loaded: !!wc,
        url: wc?.getURL() ?? '',
        canGoBack: wc?.navigationHistory.canGoBack() ?? false,
        canGoForward: wc?.navigationHistory.canGoForward() ?? false,
      };
    }),
    lastCheckAt: store.state.lastCheckAt,
    nextCheckAt: store.state.nextCheckAt,
    checking: store.state.checking,
    login: store.state.login,
    warnings: store.state.warnings,
    counts: store.state.lastCounts,
    dryRun: watcher.isDryRun,
    onboardingDismissed: store.state.onboardingDismissed,
    today: dayKey(Date.now()),
    unseenAlerts: unseenCount,
    theme: cfg.theme.enabled && cfg.theme.themeApp ? palette(cfg) : null,
    onBattery: powerMonitor.isOnBatteryPower(),
    storiesVersion,
    configVersion,
    update: getConfig().checkForUpdates ? (availableUpdate()?.version ?? null) : null,
  };
}

/** Missed-alert count, cached: it only changes when alerts fire or are marked seen. */
let unseenCount = 0;
function updateBadges() {
  const n = (unseenCount = unseenAlertCount());
  tray?.setTitle(n ? ` ${n}` : '', { fontType: 'monospacedDigit' });
  app.setBadgeCount(n);
  pushState();
}

// ---------- IPC (see preload.ts for the renderer-side API). Every argument is validated. ----------
/** Only the app's own pages (main window, menu bar panel) may call the API. */
function fromApp(e: Electron.IpcMainInvokeEvent): boolean {
  const ok = (w: BrowserWindow | null) => !!w && !w.isDestroyed() && e.sender === w.webContents;
  return (ok(win) || ok(popover)) && isAppPage(e.senderFrame?.url ?? '');
}
function handle(channel: string, fn: (e: Electron.IpcMainInvokeEvent, ...args: any[]) => unknown) {
  ipcMain.handle(channel, (e, ...args) => {
    if (!fromApp(e)) {
      log.warn(`Ignored IPC "${channel}" from an unexpected sender`);
      return undefined;
    }
    return fn(e, ...args);
  });
}
const str = (v: unknown, max = 2000) => (typeof v === 'string' && v.length <= max ? v : '');
const isKnownSource = (id: unknown) => typeof id === 'string' && !!findSource(getConfig(), id);

handle('getState', () => buildState());
handle('selectTab', (_e, id: unknown) => {
  if (isKnownSource(id)) selectTab(id as string);
});
handle('nav', (_e, action: unknown) => {
  const wc = tabs.get(activeTab)?.view?.webContents;
  if (!wc) return;
  if (action === 'back') wc.navigationHistory.goBack();
  else if (action === 'forward') wc.navigationHistory.goForward();
  else if (action === 'reload') wc.reload();
  else if (action === 'home') wc.loadURL(findSource(getConfig(), activeTab)!.homeUrl).catch(() => {});
});
handle('openStory', (_e, sourceId: unknown, url: unknown, storyId: unknown) => {
  if (!isKnownSource(sourceId) || !isHttpUrl(url)) return;
  popover?.hide();
  openStory(sourceId as string, url as string, str(storyId, 3000) || undefined);
});
handle('feedback', (_e, storyId: unknown, kind: unknown) => {
  const s = store.byId(str(storyId, 3000));
  if (s && (kind === 'up' || kind === 'down')) {
    giveFeedback(s, kind);
    store.saveStories();
  }
});
handle('days', () => availableDays());
handle('dayDigest', (_e, day: unknown) => (/^\d{4}-\d{2}-\d{2}$/.test(str(day, 10)) ? dayDigest(day as string) : []));
handle('whatsNew', () => whatsNew());
handle('morningDigest', () => morningDigest());
handle('alerts', () => alertInbox());
handle('markAlertsSeen', () => {
  markAlertsSeen();
  updateBadges();
});
handle('flaggedNow', () => flaggedNow());
handle('runCheck', () => {
  void watcher.runCheck('manual');
});
handle('getConfig', () => getConfig());
handle('getDefaults', () => getDefaults());
handle('saveConfig', async (_e, cfg: unknown) => {
  // A custom source removed in Settings takes its sign-in and site data with it, so a later source that
  // gets the same id can't inherit them (NM-A12). Turning a source off keeps them. Only here, not for a
  // hand-edited config file: a typo there falls back to the defaults and would sign you out everywhere.
  const before = getConfig().sources.custom.map((c) => c.id);
  const saved = saveConfig(cfg);
  const removed = before.filter((id) => !saved.sources.custom.some((c) => c.id === id));
  for (const id of removed) await signOutOf(id);
  return saved;
});
handle('clearSource', async (_e, id: unknown) => {
  if (!isKnownSource(id)) return false;
  const { name } = findSource(getConfig(), id as string)!;
  const options: Electron.MessageBoxOptions = {
    type: 'question',
    buttons: ['Cancel', 'Sign Out and Clear'],
    defaultId: 0,
    cancelId: 0,
    message: `Sign out of ${name} and clear its data?`,
    detail: `This deletes the cookies, storage and cache ${name} keeps in News Monitor. You'll have to sign in again. Your briefing and alerts stay.`,
  };
  const { response } = win && !win.isDestroyed() ? await dialog.showMessageBox(win, options) : await dialog.showMessageBox(options);
  if (response !== 1) return false;
  return signOutOf(id as string);
});
handle('listSources', () => {
  const cfg = getConfig();
  return allSources(cfg).map((s) => ({ id: s.id, name: s.name, short: s.short, color: s.color, homeUrl: s.homeUrl, custom: !!s.custom, requiresLogin: s.requiresLogin, preset: PRESETS.some((p) => p.id === s.id) }));
});
handle('themeOptions', (_e, flavor: unknown) => themeOptions(str(flavor, 20)));
handle('resetPrefs', () => {
  resetPrefs();
  storiesVersion++;
  pushState();
});
handle('openConfigFile', () => openConfigFile());
handle('openLog', () => openLogFile());
handle('showWindow', () => {
  popover?.hide();
  showWindow();
});
handle('downloadUpdate', () => downloadUpdate());
handle('dismissOnboarding', () => {
  store.state.onboardingDismissed = true;
  store.saveState();
  pushState();
});

function sendTestNotification() {
  log.info('Sending test notification');
  const first = activeSources(getConfig())[0];
  notify({ title: 'News Monitor', subtitle: 'Notifications are working', body: 'Click to open the app.', sourceId: first?.id, url: first?.homeUrl });
}

// ---------- menu bar: left click opens the panel, right click the menu ----------
function createTray() {
  const icon = nativeImage.createFromPath(path.join(app.getAppPath(), 'assets', 'trayTemplate.png'));
  icon.setTemplateImage(true);
  tray = new Tray(icon);
  tray.setToolTip('News Monitor');
  tray.on('click', () => togglePopover());
  tray.on('right-click', () => tray!.popUpContextMenu(trayMenu()));
}

function trayMenu() {
  const update = getConfig().checkForUpdates ? availableUpdate() : null;
  return Menu.buildFromTemplate([
    ...(update ? [{ label: `Download version ${update.version}…`, click: () => downloadUpdate() }, { type: 'separator' as const }] : []),
    { label: 'Open News Monitor', click: () => showWindow() },
    { type: 'separator' },
    { label: 'Run check now', click: () => watcher.runCheck('tray') },
    { label: 'Send test notification', click: () => sendTestNotification() },
    { type: 'separator' },
    { label: 'Open config file', click: () => openConfigFile() },
    { label: 'Open log file', click: () => openLogFile() },
    { label: 'About', click: showAbout },
    { type: 'separator' },
    {
      label: 'Quit News Monitor',
      click: () => {
        quitting = true;
        app.quit();
      },
    },
  ]);
}

function showAbout() {
  void dialog.showMessageBox({ message: 'News Monitor', detail: `Version ${app.getVersion()}\nData folder: ${app.getPath('userData')}` });
}

let popoverHiddenAt = 0;
function togglePopover() {
  if (popover?.isVisible()) {
    popover.hide();
    return;
  }
  // Clicking the icon while the panel is open blurs (hides) it first; don't reopen it.
  if (Date.now() - popoverHiddenAt < 300) return;
  if (!popover) {
    popover = new BrowserWindow({
      width: 380,
      height: 540,
      show: false,
      frame: false,
      resizable: false,
      movable: false,
      minimizable: false,
      maximizable: false,
      fullscreenable: false,
      skipTaskbar: true,
      alwaysOnTop: true,
      // A non-activating panel opens on top of whatever app is in front, full-screen apps
      // included, instead of switching the Mac to the desktop Space the app last used.
      type: 'panel',
      transparent: true,
      vibrancy: 'popover',
      visualEffectState: 'active',
      roundedCorners: true,
      webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, spellcheck: false, devTools: !app.isPackaged },
    });
    lockDownAppContents(popover);
    popover.setAlwaysOnTop(true, 'pop-up-menu');
    popover.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true, skipTransformProcessType: true });
    void popover.loadURL(appUrl('popover.html'));
    popover.on('blur', () => popover?.hide());
    popover.on('hide', () => (popoverHiddenAt = Date.now()));
  }
  const t = tray!.getBounds();
  const area = screen.getDisplayNearestPoint({ x: t.x, y: t.y }).workArea;
  const [w] = popover.getSize();
  const x = Math.round(Math.min(Math.max(t.x + t.width / 2 - w / 2, area.x + 8), area.x + area.width - w - 8));
  const y = Math.round(t.y + t.height + 4);
  popover.setPosition(x, y, false);
  popover.show();
  popover.webContents.send('state', buildState());
}

// ---------- diagnostics ----------
/** `--check-sources`: read every built-in front page once and report what was found. */
async function checkSources() {
  for (const source of PRESETS) {
    prepareSession(source.id);
    const t0 = Date.now();
    try {
      const r = sanitizeExtraction(await runInHiddenPage<unknown>(source.id, source.homeUrl, extractionScript(source)), source);
      const top = r.headlines.slice(0, 4).map((h) => `      #${h.position} ${h.fontSize}px ${h.opinion ? '[opinion] ' : ''}${h.live ? '[live] ' : ''}${h.headline.slice(0, 90)}`);
      console.log(`${source.short.padEnd(5)} ${String(r.headlines.length).padStart(3)} headlines  ${r.headlines.filter((h) => h.dek).length} with deks  ${((Date.now() - t0) / 1000).toFixed(1)}s  login: ${r.login.loggedIn} (${r.login.reason})\n${top.join('\n')}`);
    } catch (err) {
      console.log(`${source.short.padEnd(5)} FAILED: ${err}`);
    }
  }
}

/**
 * NEWS_MONITOR_BENCH=1 (with NEWS_MONITOR_METRICS=1): open every tab, hide the window, and
 * log resource use, with no checks running. Used to measure what idle tabs cost.
 */
async function runBench() {
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
  for (const id of tabs.keys()) {
    selectTab(id);
    await wait(8000);
  }
  win?.hide();
  log.info('BENCH window hidden');
}

/** NEWS_MONITOR_METRICS=1: log the app's total CPU and memory every 30 seconds. */
function startMetrics() {
  setInterval(() => {
    const m = app.getAppMetrics();
    const cpu = m.reduce((a, p) => a + p.cpu.percentCPUUsage, 0);
    const mem = m.reduce((a, p) => a + p.memory.workingSetSize, 0) / 1024;
    log.info(`METRICS processes=${m.length} cpu=${cpu.toFixed(1)}% memory=${mem.toFixed(0)}MB views=${[...tabs.values()].filter((t) => t.view).length} visible=${!!win?.isVisible()}`);
  }, 30_000);
}

