// A recording stub of the `electron` module, so tests can run the real built dist/main/main.js
// without Electron, a network or a Mac. Nothing here talks to a site: the ad blocker, fetch and every
// timer of a second or more are replaced, and userData is a throwaway folder.
const Module = require('node:module');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const DIST = path.join(__dirname, '..', '..', 'dist');
const realTimers = { setTimeout: global.setTimeout, setInterval: global.setInterval, clearTimeout: global.clearTimeout, clearInterval: global.clearInterval };

/** Unknown methods do nothing, but are recorded in `calls`. */
function recording(target) {
  target.calls ??= [];
  return new Proxy(target, {
    get(t, key, self) {
      if (key in t || typeof key === 'symbol' || key === 'then' || key === 'toJSON') return Reflect.get(t, key, self);
      return (...args) => void t.calls.push([key, ...args]);
    },
  });
}

/** An event object whose preventDefault() can be checked. */
const event = (props = {}) => ({ defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...props });
const settle = async (n = 30) => {
  for (let i = 0; i < n; i++) await new Promise((r) => setImmediate(r));
};

function createStub({ userData, config, isPackaged = false }) {
  const state = { windows: [], views: [], contents: [], sessions: new Map(), dialogs: [], opened: [], timers: [], fetches: [], dialogAnswer: 0, onCreate: null };
  let nextId = 1;

  class Session extends EventEmitter {
    constructor(partition) {
      super();
      this.partition = partition;
      this.calls = [];
      this.cookies = { flushStore: async () => {}, get: async () => [], set: async () => {} };
      this.webRequest = recording({});
      this.preloads = 0;
      this.setPermissionRequestHandler = (fn) => (this.permissionRequest = fn);
      this.setPermissionCheckHandler = (fn) => (this.permissionCheck = fn);
      return recording(this);
    }
    getUserAgent() { return 'Mozilla/5.0 Electron/1.0'; }
    registerPreloadScript() { return `preload-${++this.preloads}`; }
    async clearStorageData(...a) { this.calls.push(['clearStorageData', ...a]); }
    async clearCache(...a) { this.calls.push(['clearCache', ...a]); }
    async resolveHost() { return { endpoints: [{ address: '93.184.216.34' }] }; }
  }
  const fromPartition = (p) => {
    if (!state.sessions.has(p)) state.sessions.set(p, new Session(p));
    return state.sessions.get(p);
  };

  class WebContents extends EventEmitter {
    constructor(prefs = {}) {
      super();
      this.id = nextId++;
      this.calls = [];
      this.loads = [];
      this.sent = [];
      this.url = '';
      this.destroyed = false;
      this.session = prefs.session ?? (prefs.partition ? fromPartition(prefs.partition) : fromPartition(''));
      const top = { frameTreeNodeId: this.id * 100, frames: [], framesInSubtree: [] };
      Object.defineProperty(top, 'url', { get: () => this.url });
      this.mainFrame = top;
      this.navigationHistory = recording({ canGoBack: () => false, canGoForward: () => false });
      const self = recording(this);
      state.contents.push(self);
      electron.app.emit('web-contents-created', {}, self);
      return self;
    }
    async loadURL(url) { this.loads.push(url); this.url = url; }
    getURL() { return this.url; }
    isDestroyed() { return this.destroyed; }
    send(...a) { this.sent.push(a); }
    setWindowOpenHandler(fn) { this.windowOpen = fn; }
    async executeJavaScriptInIsolatedWorld() { return undefined; }
    async insertCSS(css) { this.calls.push(['insertCSS', css]); return 'key'; }
    close() { this.destroy(); }
    destroy() {
      if (this.destroyed) return;
      this.destroyed = true;
      this.emit('destroyed');
    }
  }

  class BrowserWindow extends EventEmitter {
    constructor(options = {}) {
      super();
      this.options = options;
      this.calls = [];
      this.title = options.title ?? '';
      this.titles = [];
      this.visible = options.show !== false;
      this.destroyed = false;
      this.contentView = recording({});
      const self = recording(this);
      state.windows.push(self);
      state.onCreate?.(self);
      this.webContents = new WebContents(options.webPreferences);
      return self;
    }
    async loadURL(url) { return this.webContents.loadURL(url); }
    show() { this.visible = true; this.emit('show'); }
    showInactive() { this.visible = true; }
    hide() { this.visible = false; this.emit('hide'); }
    isVisible() { return this.visible && !this.destroyed; }
    isDestroyed() { return this.destroyed; }
    isFullScreen() { return false; }
    setTitle(t) { this.title = t; this.titles.push({ title: t, visible: this.visible }); }
    getTitle() { return this.title; }
    getContentSize() { return [1500, 900]; }
    getSize() { return [380, 540]; }
    getBounds() { return { x: 0, y: 0, width: 1500, height: 900 }; }
    close() {
      const e = event();
      this.emit('close', e);
      if (!e.defaultPrevented) this.destroy();
    }
    destroy() {
      if (this.destroyed) return;
      this.destroyed = true;
      this.visible = false;
      this.webContents.destroy();
      this.emit('closed');
    }
  }

  class WebContentsView {
    constructor(options = {}) {
      this.options = options;
      this.calls = [];
      this.webContents = new WebContents(options.webPreferences);
      const self = recording(this);
      state.views.push(self);
      return self;
    }
  }

  const app = Object.assign(new EventEmitter(), {
    calls: [],
    isPackaged,
    name: 'News Monitor',
    userAgentFallback: 'Mozilla/5.0 Electron/1.0',
    commandLine: { hasSwitch: () => false, appendSwitch: () => {} },
    dock: recording({}),
    getAppPath: () => path.join(DIST, '..'),
    getPath: (n) => (n === 'userData' ? userData : n === 'exe' ? path.join(userData, 'News Monitor') : os.tmpdir()),
    getVersion: () => '0.0.0',
    requestSingleInstanceLock: () => true,
    whenReady: () => Promise.resolve(),
    isInApplicationsFolder: () => false,
    getLoginItemSettings: () => ({ wasOpenedAtLogin: false }),
    getAppMetrics: () => [],
  });

  const ipcMain = Object.assign(new EventEmitter(), {
    handlers: new Map(),
    handle(channel, fn) { this.handlers.set(channel, fn); },
  });

  class Tray extends EventEmitter {
    constructor() { super(); return recording(this); }
    getBounds() { return { x: 100, y: 0, width: 20, height: 20 }; }
  }

  const area = { x: 0, y: 0, width: 1920, height: 1080 };
  const ask = (args, sync) => {
    const options = args.at(-1);
    state.dialogs.push({ sync, options });
    return state.dialogAnswer;
  };
  const electron = {
    app: recording(app),
    ipcMain,
    BrowserWindow,
    WebContentsView,
    Tray,
    Menu: { setApplicationMenu() {}, buildFromTemplate: (t) => t },
    nativeImage: { createFromPath: () => recording({}) },
    powerMonitor: Object.assign(new EventEmitter(), { isOnBatteryPower: () => false }),
    screen: { getDisplayMatching: () => ({ bounds: area, workArea: area }), getDisplayNearestPoint: () => ({ bounds: area, workArea: area }) },
    session: { get defaultSession() { return fromPartition(''); }, fromPartition },
    webContents: { fromId: (id) => state.contents.find((c) => c.id === id) },
    shell: { openExternal: async (u) => void state.opened.push(u), openPath: async () => '' },
    net: { fetch: async (u) => { state.fetches.push(String(u)); throw new Error('no network in tests'); } },
    dialog: {
      showMessageBoxSync: (...a) => ask(a, true),
      showMessageBox: async (...a) => ({ response: ask(a, false) }),
    },
    protocol: {
      schemes: [],
      handlers: new Map(),
      registerSchemesAsPrivileged(s) { this.schemes.push(...s); },
      handle(scheme, fn) { this.handlers.set(scheme, fn); },
    },
    Notification: Object.assign(class extends EventEmitter { show() {} }, { isSupported: () => false }),
  };
  if (config) {
    const defaults = JSON.parse(fs.readFileSync(path.join(DIST, '..', 'default-config.json'), 'utf8'));
    fs.writeFileSync(path.join(userData, 'config.json'), JSON.stringify({ ...defaults, checkForUpdates: false, ...config }));
  }
  return { electron, state };
}

/**
 * Load dist/main/main.js against the stub and wait until its window exists. Call `close()` when done:
 * it puts the real modules, timers and fetch back.
 */
async function loadMain({ config = { sources: { enabled: ['nyt'], custom: [] } } } = {}) {
  const userData = fs.mkdtempSync(path.join(os.tmpdir(), 'nm-stub-'));
  const { electron, state } = createStub({ userData, config });
  const saved = { load: Module._load, fetch: global.fetch, watch: fs.watch, log: console.log, env: process.env.NEWS_MONITOR_USER_DATA };
  const listeners = { uncaughtException: process.listeners('uncaughtException'), unhandledRejection: process.listeners('unhandledRejection') };
  const logs = [];
  const drop = () => {
    for (const k of Object.keys(require.cache)) if (k.startsWith(DIST + path.sep)) delete require.cache[k];
  };
  drop();
  const adblock = { ElectronBlocker: { fromPrebuiltAdsAndTracking: async () => { throw new Error('no filter lists in tests'); }, parse: () => { throw new Error('no filter lists in tests'); } } };
  Module._load = function (request, ...rest) {
    if (request === 'electron') return electron;
    if (request === '@ghostery/adblocker-electron') return adblock;
    return saved.load.call(this, request, ...rest);
  };
  fs.watch = () => ({ close() {} });
  global.fetch = electron.net.fetch;
  console.log = (...a) => logs.push(a.join(' '));
  process.env.NEWS_MONITOR_USER_DATA = '';
  // Timers of a second or more never run by themselves; tests run them with fire().
  const fake = (repeat, real) => (fn, ms = 0, ...args) => {
    if (ms < 1000) return real(fn, ms, ...args);
    const t = { fn: () => fn(...args), ms, repeat, active: true, unref() { return t; }, ref() { return t; } };
    state.timers.push(t);
    return t;
  };
  const clear = (real) => (t) => (t && typeof t === 'object' && 'repeat' in t && 'fn' in t ? void (t.active = false) : real(t));
  global.setTimeout = fake(false, realTimers.setTimeout);
  global.setInterval = fake(true, realTimers.setInterval);
  global.clearTimeout = clear(realTimers.clearTimeout);
  global.clearInterval = clear(realTimers.clearInterval);

  const close = () => {
    Module._load = saved.load;
    fs.watch = saved.watch;
    global.fetch = saved.fetch;
    console.log = saved.log;
    if (saved.env === undefined) delete process.env.NEWS_MONITOR_USER_DATA;
    else process.env.NEWS_MONITOR_USER_DATA = saved.env;
    Object.assign(global, realTimers);
    for (const [name, before] of Object.entries(listeners)) {
      for (const l of process.listeners(name)) if (!before.includes(l)) process.removeListener(name, l);
    }
    drop();
    fs.rmSync(userData, { recursive: true, force: true });
  };
  try {
    require(path.join(DIST, 'main', 'main.js'));
    await settle();
  } catch (err) {
    close();
    throw err;
  }
  const win = state.windows[0];
  /** Call an IPC handler as the app's own page (or as `from`). */
  const invoke = async (channel, ...args) => electron.ipcMain.handlers.get(channel)({ sender: win.webContents, senderFrame: { url: win.webContents.url } }, ...args);
  /** Run every pending timer of exactly this length. */
  const fire = async (ms) => {
    for (const t of state.timers.filter((x) => x.active && x.ms === ms)) {
      if (!t.repeat) t.active = false;
      t.fn();
    }
    await settle(5);
  };
  /** Show the window and return the visible tab of `id`. */
  const openTab = async (id) => {
    win.emit('ready-to-show');
    await invoke('selectTab', id);
    return state.views.find((v) => v.options.webPreferences.partition === `persist:${id}` && !v.webContents.destroyed).webContents;
  };
  /** The top page of a tab reports a link click, as linkPreload.ts does. */
  const click = (wc, href) => electron.ipcMain.emit('nm-link:clicked', { sender: wc, senderFrame: wc.mainFrame }, href);
  /** A page calls window.open: ask the handler and, if allowed, create the window as Electron does. */
  const openWindow = (wc, url, details = {}) => {
    const result = wc.windowOpen({ url, frameName: '', features: '', disposition: 'new-window', referrer: { url: wc.url, policy: 'strict-origin-when-cross-origin' }, ...details });
    if (result.action !== 'allow') return { result, child: null };
    const child = new electron.BrowserWindow({ ...result.overrideBrowserWindowOptions, webPreferences: { ...result.overrideBrowserWindowOptions?.webPreferences, session: wc.session } });
    wc.emit('did-create-window', child, { url, options: child.options });
    return { result, child };
  };
  return { electron, state, app: electron.app, win, logs, invoke, fire, openTab, click, openWindow, settle, event, userData, dist: (m) => require(path.join(DIST, 'main', m)), close };
}

module.exports = { loadMain, event, settle };
