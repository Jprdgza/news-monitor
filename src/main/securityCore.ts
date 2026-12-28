// Pure security checks (no Electron) so they can be unit-tested.

/** The only command-line arguments a packaged build accepts (see main.ts). */
export const ALLOWED_FLAGS = new Set(['--dry-run', '--once', '--check-sources', '--test-notification']);

/**
 * Chromium/Electron switches that would hand another program control over the signed-in sessions:
 * a debugger, a proxy that can read every request, or certificate and sandbox checks turned off.
 * Checked with app.commandLine.hasSwitch() as a second line of defense behind the allowlist.
 */
export const DANGEROUS_SWITCHES = [
  'remote-debugging-port',
  'remote-debugging-pipe',
  'remote-debugging-address',
  'remote-allow-origins',
  'inspect',
  'inspect-brk',
  'inspect-port',
  'proxy-server',
  'proxy-pac-url',
  'proxy-auto-detect',
  'host-resolver-rules',
  'host-rules',
  'ignore-certificate-errors',
  'ignore-certificate-errors-spki-list',
  'ignore-urlfetcher-cert-requests',
  'disable-web-security',
  'no-sandbox',
  'disable-site-isolation-trials',
  'js-flags',
  'user-data-dir',
  'load-extension',
  'enable-logging',
  'log-net-log',
  'ssl-key-log-file',
];

/**
 * Returns the first argument a packaged build should refuse to start with, or undefined.
 * `argv` is process.argv without the executable. Anything that isn't one of the app's own
 * flags is refused, including Chromium switches such as --proxy-server or --ignore-certificate-errors.
 * macOS may add a -psn_… process serial number when launched from Finder; that one is allowed.
 */
export function unexpectedLaunchArg(argv: readonly string[]): string | undefined {
  return argv.find((a) => !ALLOWED_FLAGS.has(a) && !/^-psn_\d+_\d+$/.test(a));
}

/**
 * Is SSLKEYLOGFILE set (NM-A09)? Chromium then writes the keys of every https connection to that file, so
 * another program could read the signed-in traffic. It is an environment variable, so the argument
 * check doesn't see it.
 */
export const tlsKeyLogRequested = (env: Readonly<Record<string, string | undefined>>): boolean => !!env.SSLKEYLOGFILE;

/**
 * Arguments for `codesign` to check the app's own bundle (NM-37, NM-A08). With a pinned certificate the
 * signature must also be from that certificate and for this app, not just any valid one.
 */
export function bundleCheckArgs(bundle: string, pin?: { identifier: string; certificate: string }): string[] {
  const args = ['--verify', '--deep', '--strict'];
  if (pin?.certificate) {
    if (!/^[0-9A-F]{40}$/i.test(pin.certificate) || !/^[\w.-]+$/.test(pin.identifier)) throw new Error('invalid signing pin');
    args.push(`-R=identifier "${pin.identifier}" and certificate leaf = H"${pin.certificate}"`);
  }
  return [...args, bundle];
}

export type BundleRun = 'pass' | 'fail' | 'timeout' | 'missing';
export type BundleCheck = 'ok' | 'changed' | 'unchecked';
/** How long codesign gets, first and on the one retry. */
export const BUNDLE_CHECK_MS = [20_000, 60_000] as const;

/**
 * Turn codesign's outcome into a decision (NM-A08). A timeout is tried once more with longer, then the
 * app refuses to start: before, slowing the check down was enough to skip it. A Mac where codesign
 * can't run at all isn't locked out; the caller logs it.
 */
export async function checkBundle(run: (timeoutMs: number) => Promise<BundleRun>, warn: (m: string) => void): Promise<BundleCheck> {
  for (const ms of BUNDLE_CHECK_MS) {
    const r = await run(ms);
    if (r === 'pass') return 'ok';
    if (r === 'fail') return 'changed';
    if (r === 'missing') {
      warn("Couldn't run codesign to check the app's own signature; continuing");
      return 'ok';
    }
    warn(`Checking the app's own signature took longer than ${ms / 1000} seconds`);
  }
  return 'unchecked';
}

/** A URL as the gate compares it: `new URL().href`, or '' if it doesn't parse. */
export function normalizeLinkUrl(url: string): string {
  try {
    return new URL(url).href;
  } catch {
    return '';
  }
}

/**
 * Decides whether a page may open a URL outside itself: the default browser (NM-08), a sign-in
 * popup (NM-20), a download (NM-19) or an off-site navigation (NM-33). Since NM-32 a click or key
 * press anywhere in the tab isn't enough, because the page and all of its ad iframes share one
 * webContents. What counts is a report from the tab's own top-level page (a session preload, see
 * linkPreload.ts) that the user clicked, or pressed Enter on, a link to exactly this URL in the
 * last moment. Each report allows one open. For "Sign in with Google/Apple" buttons drawn inside
 * the provider's own iframe, a click in that provider's frame allows one popup to that provider.
 */
export class LinkGate {
  #links = new Map<number, { url: string; at: number; used: boolean }>();
  #providers = new Map<number, { host: string; at: number; used: boolean }>();
  #clicks = new Map<number, { at: number; used: boolean }>();
  #windowMs: number;

  constructor(windowMs = 2000) {
    this.#windowMs = windowMs;
  }

  #fresh(r: { at: number; used: boolean } | undefined, now: number): boolean {
    return !!r && !r.used && now >= r.at && now - r.at <= this.#windowMs;
  }

  /**
   * The top-level page reported a link the user clicked or pressed Enter on. A report from any
   * other frame (an ad iframe) is ignored.
   */
  noteLink(contentsId: number, url: string, fromMainFrame: boolean, now: number) {
    const href = normalizeLinkUrl(url);
    if (!fromMainFrame || !href) return;
    this.#links.set(contentsId, { url: href, at: now, used: false });
  }

  /** The user clicked inside an identity provider's own frame (its sign-in button). */
  noteProviderClick(contentsId: number, providerHost: string, now: number) {
    if (!providerHost) return;
    this.#providers.set(contentsId, { host: providerHost.toLowerCase(), at: now, used: false });
  }

  /** A trusted mouse click or tap anywhere in the tab. Only ever used to offer a confirmation dialog. */
  noteClick(contentsId: number, now: number) {
    this.#clicks.set(contentsId, { at: now, used: false });
  }

  /** Did the user just click or press Enter on a link to exactly this URL in the top page? Used once. */
  allowUrl(contentsId: number, url: string, now: number): boolean {
    const r = this.#links.get(contentsId);
    const href = normalizeLinkUrl(url);
    if (!href || !this.#fresh(r, now) || r!.url !== href) return false;
    r!.used = true;
    return true;
  }

  /** May this tab open a sign-in popup to `url` (whose host is a listed provider)? Used once. */
  allowProviderPopup(contentsId: number, url: string, now: number): boolean {
    if (this.allowUrl(contentsId, url, now)) return true;
    const p = this.#providers.get(contentsId);
    let host = '';
    try {
      host = new URL(url).hostname.toLowerCase();
    } catch {
      return false;
    }
    if (!this.#fresh(p, now) || p!.host !== host) return false;
    p!.used = true;
    return true;
  }

  /** Was there a trusted click in the tab just now (for the confirmation dialog only)? Used once. */
  recentClick(contentsId: number, now: number): boolean {
    const c = this.#clicks.get(contentsId);
    if (!this.#fresh(c, now)) return false;
    c!.used = true;
    return true;
  }

  forget(contentsId: number) {
    this.#links.delete(contentsId);
    this.#providers.delete(contentsId);
    this.#clicks.delete(contentsId);
  }
}

/**
 * Input events recorded as a click in a tab (only to offer a confirmation dialog, NM-32). Key
 * presses never count: Space or an arrow key to scroll must not let an ad open anything.
 */
export const GESTURE_INPUT_TYPES = new Set(['mouseDown', 'gestureTap']);

/** How many launches the cookie re-encryption may fail to verify before the plain-text copies are removed anyway. */
export const MAX_COOKIE_MIGRATION_ATTEMPTS = 3;

/**
 * After a launch where the re-encrypted cookies didn't verify: either try again next launch, or
 * give up and remove the plain-text backup and any plain-text rows left (NM-09). Before, the
 * backup and the plain-text rows could stay on disk forever without anyone noticing.
 */
export function cookieMigrationAfterFailure(attempts: number | undefined): { attempts: number; giveUp: boolean } {
  const next = (Number.isFinite(attempts) && attempts! > 0 ? attempts! : 0) + 1;
  return { attempts: next, giveUp: next >= MAX_COOKIE_MIGRATION_ATTEMPTS };
}

/**
 * May a page start a download (NM-19)? Never from a hidden check window or a destroyed page, and in
 * a visible tab only right after a click or key press there. Otherwise an ad in a background check
 * could pop up a Save dialog with a file name of its choosing, such as "News Monitor Update.dmg".
 */
export function downloadAllowed(o: { hidden: boolean; gesture: boolean }): boolean {
  return !o.hidden && o.gesture;
}

/** Third-party sign-in providers that may open as popups. Publisher sign-in stays inside the tab. */
const IDENTITY_HOSTS = new Set([
  'accounts.google.com',
  'appleid.apple.com',
  'www.facebook.com',
  'm.facebook.com',
  'login.microsoftonline.com',
  'login.live.com',
]);
/**
 * www.facebook.com and m.facebook.com also serve any page, so only their login and OAuth paths
 * count as sign-in (NM-33).
 */
const FACEBOOK_HOSTS = new Set(['www.facebook.com', 'm.facebook.com']);
const FACEBOOK_SIGN_IN_PATH = /^\/(?:(?:v\d+(?:\.\d+)?\/)?dialog\/oauth|login(?:\.php)?|checkpoint|two_step_verification)(?:[/?#]|$)/;

/** Is this an https sign-in page of a listed identity provider? */
export function isIdentityProvider(url: string): boolean {
  try {
    const u = new URL(url);
    const host = u.hostname.toLowerCase();
    if (u.protocol !== 'https:' || !IDENTITY_HOSTS.has(host)) return false;
    return !FACEBOOK_HOSTS.has(host) || FACEBOOK_SIGN_IN_PATH.test(u.pathname);
  } catch {
    return false;
  }
}

/** Hosts a provider's own sign-in flow passes through; allowed as navigations, never opened as popups themselves. */
const PROVIDER_FLOW_HOSTS = new Set(['accounts.youtube.com', 'idmsa.apple.com', 'account.live.com', 'login.microsoft.com']);

/**
 * May a site tab or a sign-in popup's main frame go to `url` (NM-33)? A sign-in popup may only show
 * identity-provider sign-in pages (and the hosts their flow passes through) and the opener source's
 * own https pages, for the OAuth return. A tab stays on its source's own https hosts, plus identity-provider
 * sign-in. Anything else is refused; for a tab, main.ts may send it to the browser after a matching
 * link click (NM-32).
 */
export function navigationAllowed(o: { url: string; kind: 'tab' | 'popup'; sourceHosts: readonly string[] }): boolean {
  let u: URL;
  try {
    u = new URL(o.url);
  } catch {
    return false;
  }
  // Plain http never loads, in a tab either: anyone on the network could rewrite the page (NM-A03).
  if (u.protocol !== 'https:') return false;
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (isIdentityProvider(o.url) || PROVIDER_FLOW_HOSTS.has(host)) return true;
  return onHosts(host, o.sourceHosts);
}

/**
 * The life of one sign-in popup, without Electron (NM-A01). It stays hidden (`waiting`) until a page
 * that navigationAllowed() accepts has committed, and only then shows. A main-frame navigation
 * anywhere else, in any state, closes it. Chromium commits about:blank without a request, so
 * will-navigate never fires for it, and document.write() into the window's first empty document
 * fires no navigation event at all: that is why the window can't show before a real commit.
 */
export class PopupGuard {
  state: 'waiting' | 'shown' | 'closed' = 'waiting';
  #first = true;
  constructor(private readonly sourceHosts: readonly string[]) {}

  /** A main-frame navigation to another document started. */
  started(url: string): 'ok' | 'close' {
    return this.#check(url);
  }

  /** A main-frame document committed. 'show' means: set the title, then show the window. */
  committed(url: string): 'ok' | 'show' | 'close' {
    const r = this.#check(url);
    this.#first = false;
    if (r === 'close' || this.state === 'shown' || !this.#allowed(url)) return r;
    this.state = 'shown';
    return 'show';
  }

  /** Nothing valid committed in time. */
  timedOut(): 'ok' | 'close' {
    return this.state === 'waiting' ? this.#close() : 'ok';
  }

  #allowed(url: string) {
    return navigationAllowed({ url, kind: 'popup', sourceHosts: this.sourceHosts });
  }
  #close(): 'close' {
    this.state = 'closed';
    return 'close';
  }
  #check(url: string): 'ok' | 'close' {
    if (this.state === 'closed') return 'close';
    if (this.#allowed(url)) return 'ok';
    // The window's very first empty document, while nobody can see it. Any commit ends that.
    if (this.#first && this.state === 'waiting' && (url === '' || url === 'about:blank')) return 'ok';
    return this.#close();
  }
}

/** How long a sign-in popup may stay hidden before it is thrown away (NM-A01). */
export const POPUP_TIMEOUT_MS = 15_000;

/**
 * The host of the page that asked for a sign-in popup, for the confirmation dialog, or '' when it
 * isn't one of the source's own https pages or can't be told (NM-A01). `referrer` comes from the
 * window-open request and names the frame that called window.open(), so an ad's iframe shows up as
 * the ad's host; a frame that hides its referrer counts as untrusted.
 */
export function askingHost(referrer: string | undefined, sourceHosts: readonly string[]): string {
  const host = httpsHost(referrer ?? '');
  return onHosts(host, sourceHosts) ? host : '';
}

/**
 * The https version of a plain http URL on the source's own hosts, or null for anything else (NM-A03).
 * A link or redirect to http:// on the source's site loads this instead.
 */
export function httpsUpgrade(url: string, sourceHosts: readonly string[]): string | null {
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' || u.username || u.password || u.port) return null;
    if (!onHosts(u.hostname.toLowerCase(), sourceHosts)) return null;
    u.protocol = 'https:';
    return u.href;
  } catch {
    return null;
  }
}

/** Allows `max` events per `windowMs`; used so an https page that redirects back to http can't loop (NM-A03). */
export class RateLimit {
  #times: number[] = [];
  constructor(
    private readonly max: number,
    private readonly windowMs: number
  ) {}
  allow(now: number): boolean {
    this.#times = this.#times.filter((t) => now - t < this.windowMs);
    if (this.#times.length >= this.max) return false;
    this.#times.push(now);
    return true;
  }
}

/**
 * May a page open a third-party sign-in popup (NM-20, NM-32)? Only for a listed identity provider,
 * and only for a link the user clicked in the top page or a click in that provider's own frame,
 * so an ad can't pop up a Google or Apple consent screen. A non-provider URL uses up nothing.
 */
export function identityPopupAllowed(isProvider: boolean, gate: LinkGate, contentsId: number, url: string, now: number): boolean {
  return isProvider && gate.allowProviderPopup(contentsId, url, now);
}

/** The only permissions a site tab can get, and only for the source's own top-level page (NM-23). */
export const SITE_PERMISSIONS = new Set(['clipboard-sanitized-write', 'fullscreen']);

/**
 * Video players that articles embed in an iframe and that may go full screen, on a source's own
 * page only. Their pages show the provider's player, not something an ad controls, and the native
 * strip still names the tab's real host. Every other iframe, ads included, is refused (NM-23).
 * Hosts that serve players built by any customer (Brightcove, JW Player) run that customer's
 * scripts, so they are not on this list; a source can pin its own account instead (`videoEmbeds`,
 * NM-30).
 */
export const VIDEO_EMBED_HOSTS = ['youtube.com', 'youtube-nocookie.com', 'vimeo.com', 'dailymotion.com'];

const httpsHost = (url: string) => {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' ? u.hostname.toLowerCase().replace(/\.$/, '') : '';
  } catch {
    return '';
  }
};
const onHosts = (host: string, hosts: readonly string[]) => !!host && hosts.some((h) => host === h || host.endsWith('.' + h));

/**
 * Is `url` under one of these exact https origin + path prefixes, such as
 * 'https://players.brightcove.net/<publisher account>/'? A prefix must end in '/' below the root,
 * so it pins one account rather than the whole host (NM-30).
 */
function underPrefix(url: string, prefixes: readonly string[] | undefined): boolean {
  if (!prefixes?.length) return false;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:') return false;
  return prefixes.some((p) => {
    try {
      const pre = new URL(p);
      return pre.protocol === 'https:' && pre.pathname.length > 1 && pre.pathname.endsWith('/') && !pre.search && u.origin === pre.origin && u.pathname.startsWith(pre.pathname);
    } catch {
      return false;
    }
  });
}

/**
 * May a site tab's frame use this permission (NM-23)? Full screen and sanitized clipboard writes
 * only, for the main frame on the source's own hosts. Besides that, full screen (never the
 * clipboard) for a known video player's iframe, when the tab's top page (`topUrl`) is the
 * source's own and the player is a direct child of that page (`directChildOfTop`), not a frame
 * inside an ad (NM-30). Before, any frame, ads included, could take the window into macOS full
 * screen and hide the toolbar's real-host label.
 */
export function permissionAllowed(o: {
  permission: string;
  isMainFrame: boolean;
  requestingUrl: string;
  topUrl?: string;
  directChildOfTop?: boolean;
  source: { hosts: string[]; videoEmbeds?: string[] } | undefined;
}): boolean {
  if (!SITE_PERMISSIONS.has(o.permission) || !o.source) return false;
  const host = httpsHost(o.requestingUrl);
  if (o.isMainFrame) return onHosts(host, o.source.hosts);
  if (o.permission !== 'fullscreen' || o.directChildOfTop !== true) return false;
  if (!onHosts(httpsHost(o.topUrl ?? ''), o.source.hosts)) return false;
  return onHosts(host, VIDEO_EMBED_HOSTS) || underPrefix(o.requestingUrl, o.source.videoEmbeds);
}
