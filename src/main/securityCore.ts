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
 * Decides whether a page may send a link to the user's default browser (NM-08). A page or an ad
 * inside it can call window.open() at any time; only a click or key press in that page in the last
 * moment counts, and each one opens at most one link.
 */
export class ExternalOpenGate {
  #gestures = new Map<number, { at: number; used: boolean }>();
  #windowMs: number;

  constructor(windowMs = 2000) {
    this.#windowMs = windowMs;
  }

  /** Record a click, tap or key press in the page with this webContents id. */
  noteGesture(contentsId: number, now: number) {
    this.#gestures.set(contentsId, { at: now, used: false });
  }

  /** May this page open a link in the browser now? Uses up the gesture if so. */
  allow(contentsId: number, now: number): boolean {
    const g = this.#gestures.get(contentsId);
    if (!g || g.used || now - g.at > this.#windowMs || now < g.at) return false;
    g.used = true;
    return true;
  }

  forget(contentsId: number) {
    this.#gestures.delete(contentsId);
  }
}

/** Input events that count as the user acting on a page. */
export const GESTURE_INPUT_TYPES = new Set(['mouseDown', 'mouseUp', 'rawKeyDown', 'keyDown', 'gestureTap']);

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

/**
 * May a page open a third-party sign-in popup (NM-20)? Only for a listed identity provider, and only
 * right after a click or key press in that page, so an ad can't pop up a Google or Apple consent
 * screen on a timer. A non-provider URL doesn't use up the click.
 */
export function identityPopupAllowed(isProvider: boolean, gate: ExternalOpenGate, contentsId: number, now: number): boolean {
  return isProvider && gate.allow(contentsId, now);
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
