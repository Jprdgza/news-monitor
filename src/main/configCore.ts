// Config shape, validation and merging. Pure (no Electron) so it can be unit-tested.
// Anything coming from disk or from the settings panel goes through sanitizeConfig(), which
// keeps the shape of the defaults, clamps numbers to sane ranges and drops unknown junk.

export interface CustomSourceInput {
  id: string;
  name: string;
  homeUrl: string;
  rssUrl?: string;
  articlePattern?: string;
  requiresLogin?: boolean;
}

export interface Config {
  version: number;
  alertThreshold: number;
  overnightThresholdMultiplier: number;
  maxAlertsPerDay: number;
  followUpExtraScore: number;
  dryRun: boolean;
  /** Look for a newer release on GitHub about once a day (nothing is installed automatically). */
  checkForUpdates: boolean;
  sources: { enabled: string[]; custom: CustomSourceInput[] };
  polling: {
    timezone: string;
    dayStartHour: number;
    dayEndHour: number;
    dayIntervalMinutes: number;
    dayJitterMinutes: number;
    nightIntervalMinutes: number;
    nightJitterMinutes: number;
  };
  efficiency: {
    blockAds: boolean;
    unloadTabsAfterMinutes: number;
    batteryIntervalMultiplier: number;
    slowerWhenLocked: boolean;
    loadImagesInChecks: boolean;
  };
  digest: { morningStartHour: number; topCount: number; macroCount: number; microCount: number; radarCount: number; diversity: number };
  theme: { enabled: boolean; flavor: string; accent: string; background: string; text: string; themeApp: boolean; perSource: Record<string, boolean> };
  personalization: { enabled: boolean; affectAlerts: boolean };
  weights: {
    leadStory: number;
    topSlot: number;
    topSlotCount: number;
    coverageFirst: number;
    coverageEach: number;
    coverageMax: number;
    topOnMultiple: number;
    liveOrBreaking: number;
    breaking: number;
    liveMaxAgeHours: number;
    freshAtTop: number;
    persistence: number;
    persistenceChecks: number;
    keywordPerCategory: number;
    keywordMax: number;
    opinionMultiplier: number;
    shortHeadlinePenalty: number;
    questionPenalty: number;
    routineLivePenalty: number;
  };
  matching: {
    sameStorySimilarity: number;
    clusterSimilarity: number;
    clusterMinSharedWords: number;
    clusterWindowHours: number;
    alertDedupeHours: number;
  };
  previews: { enabled: boolean; maxPerCheck: number; secondsBetween: number };
  minHeadlinesBeforeFallback: number;
  keywords: Record<string, string[]>;
}

/** Allowed ranges for numeric settings (path → [min, max]). Anything else: [0, 1000]. */
const BOUNDS: Record<string, [number, number]> = {
  alertThreshold: [1, 50],
  overnightThresholdMultiplier: [1, 5],
  maxAlertsPerDay: [0, 100],
  'polling.dayStartHour': [0, 23],
  'polling.dayEndHour': [1, 24],
  'polling.dayIntervalMinutes': [3, 240],
  'polling.nightIntervalMinutes': [5, 600],
  'polling.dayJitterMinutes': [0, 60],
  'polling.nightJitterMinutes': [0, 120],
  'efficiency.unloadTabsAfterMinutes': [0, 1440],
  'efficiency.batteryIntervalMultiplier': [1, 5],
  'digest.morningStartHour': [0, 23],
  'digest.topCount': [0, 30],
  'digest.macroCount': [0, 30],
  'digest.microCount': [0, 30],
  'digest.radarCount': [0, 30],
  'digest.diversity': [0, 1],
  'previews.maxPerCheck': [0, 20],
  'previews.secondsBetween': [1, 120],
  'matching.sameStorySimilarity': [0.1, 1],
  'matching.clusterSimilarity': [0.05, 1],
  'weights.opinionMultiplier': [0, 1],
  minHeadlinesBeforeFallback: [0, 100],
};

export const FLAVORS = ['latte', 'frappe', 'macchiato', 'mocha'];
export const ACCENTS = ['rosewater', 'flamingo', 'pink', 'mauve', 'red', 'maroon', 'peach', 'yellow', 'green', 'teal', 'sky', 'sapphire', 'blue', 'lavender'];

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);
const HEX = /^#[0-9a-f]{6}$/i;
const ID = /^[a-z0-9][a-z0-9-]{0,40}$/;

export function isHttpUrl(s: unknown, httpsOnly = false): boolean {
  if (typeof s !== 'string' || s.length > 2000) return false;
  try {
    const u = new URL(s);
    return httpsOnly ? u.protocol === 'https:' : u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

/** Is this an http(s) URL on a public host? (Refuses localhost, private IPs, .local names.) */
export function isPublicHttpUrl(url: string): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
  if (u.username || u.password) return false;
  // One trailing dot is the same host ("localhost." is localhost) and would beat every suffix check (NM-22).
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h || h.endsWith('.')) return false;
  if (!h.includes('.') || /\.(local|localhost|internal|lan|home|test|home\.arpa|corp|intranet|private)$/.test(h)) return false;
  if (/^[\d.]+$/.test(h)) return isPublicIp(h);
  if (h.includes(':')) return false; // IPv6 literals
  return true;
}

/**
 * Is this IP address on the public internet? Private, loopback, link-local, carrier-grade NAT,
 * benchmarking, documentation, multicast and reserved ranges are not (NM-05).
 */
export function isPublicIp(ip: string): boolean {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b, c] = v4.slice(1).map(Number);
    if (v4.slice(1).some((n) => Number(n) > 255)) return false;
    return !(
      a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 192 && b === 88 && c === 99) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113) ||
      a >= 224 // multicast 224/4, reserved 240/4, broadcast
    );
  }
  const v6 = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (!v6.includes(':')) return false;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v6);
  if (mapped) return isPublicIp(mapped[1]);
  // Global unicast is 2000::/3. Everything else (link-local fe80::/10, unique-local fc00::/7,
  // multicast ff00::/8, NAT64 and other special prefixes) is refused.
  const g = hextets(v6);
  if (!g || g[0] < 0x2000 || g[0] > 0x3fff) return false;
  if (g[0] === 0x2002) return false; // 6to4
  if (g[0] === 0x3fff && g[1] < 0x1000) return false; // 3fff::/20, documentation (NM-A18)
  if (g[0] === 0x2001) {
    if (g[1] === 0 || g[1] === 0xdb8) return false; // Teredo, documentation
    if (g[1] === 2 && g[2] === 0) return false; // 2001:2::/48, benchmarking (NM-A18)
    if (g[1] >= 0x10 && g[1] <= 0x2f) return false; // 2001:10::/28 and 2001:20::/28, ORCHID (NM-A18)
  }
  return true;
}

/** The eight 16-bit groups of an IPv6 address, or null if it isn't one. */
function hextets(ip: string): number[] | null {
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const parts = halves.map((h) => (h ? h.split(':') : []));
  const missing = 8 - parts.flat().length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const all = halves.length === 1 ? parts[0] : [...parts[0], ...Array<string>(missing).fill('0'), ...parts[1]];
  return all.every((p) => /^[0-9a-f]{1,4}$/.test(p)) ? all.map((p) => parseInt(p, 16)) : null;
}

/**
 * Does every address this host name resolves to sit on the public internet? Catches names such
 * as 127.0.0.1.nip.io that point at the Mac itself or the LAN while looking public (NM-05).
 * `lookup` is dns.promises.lookup in the app and a stub in tests.
 */
export async function resolvesToPublicIps(
  host: string,
  lookup: (host: string, opts: { all: true; verbatim: true }) => Promise<{ address: string }[]>
): Promise<boolean> {
  try {
    const addrs = await lookup(host.replace(/^\[|\]$/g, ''), { all: true, verbatim: true });
    return addrs.length > 0 && addrs.every((a) => isPublicIp(a.address));
  } catch {
    return false;
  }
}

function validRegex(s: unknown): s is string {
  if (typeof s !== 'string' || s.length > 500) return false;
  try {
    new RegExp(s);
    return true;
  } catch {
    return false;
  }
}

function sanitizeCustom(list: unknown): CustomSourceInput[] {
  if (!Array.isArray(list)) return [];
  const out: CustomSourceInput[] = [];
  for (const c of list.slice(0, 30)) {
    // Public https sites only: a custom source gets a signed-in session and background checks,
    // which must not be pointed at the Mac itself or the LAN (NM-10).
    if (!isObj(c) || !ID.test(String(c.id)) || !isHttpUrl(c.homeUrl, true) || !isPublicHttpUrl(String(c.homeUrl))) continue;
    out.push({
      id: String(c.id),
      name: String(c.name || c.id).slice(0, 60),
      homeUrl: String(c.homeUrl),
      ...(isHttpUrl(c.rssUrl, true) && isPublicHttpUrl(String(c.rssUrl)) ? { rssUrl: String(c.rssUrl) } : {}),
      ...(validRegex(c.articlePattern) && c.articlePattern ? { articlePattern: c.articlePattern } : {}),
      requiresLogin: !!c.requiresLogin,
    });
  }
  return out;
}

/** Recursively coerce `input` to the shape of `defaults`. */
function coerce(defaults: any, input: any, path: string): any {
  if (typeof defaults === 'number') {
    const n = typeof input === 'number' ? input : typeof input === 'string' && input.trim() !== '' ? Number(input) : NaN;
    if (!Number.isFinite(n)) return defaults;
    const [min, max] = BOUNDS[path] ?? [0, 1000];
    return Math.min(max, Math.max(min, n));
  }
  if (typeof defaults === 'boolean') return typeof input === 'boolean' ? input : defaults;
  if (typeof defaults === 'string') return typeof input === 'string' ? input.slice(0, 200) : defaults;
  if (Array.isArray(defaults)) {
    if (!Array.isArray(input)) return defaults;
    return input.filter((x) => typeof x === 'string').map((x: string) => x.slice(0, 100)).slice(0, 300);
  }
  if (isObj(defaults)) {
    const out: any = {};
    for (const key of Object.keys(defaults)) out[key] = coerce(defaults[key], isObj(input) ? input[key] : undefined, path ? `${path}.${key}` : key);
    return out;
  }
  return defaults;
}

export function sanitizeConfig(defaults: Config, input: unknown): Config {
  const raw = isObj(input) ? input : {};
  const cfg = coerce(defaults, raw, '') as Config;

  // Free-form sections the generic coercion can't express.
  if (isObj(raw.keywords)) {
    const kw: Record<string, string[]> = {};
    for (const [cat, words] of Object.entries(raw.keywords).slice(0, 30)) {
      if (!Array.isArray(words)) continue;
      kw[String(cat).slice(0, 40)] = words.filter((w) => typeof w === 'string' && w.trim()).map((w: string) => w.trim().slice(0, 60)).slice(0, 200);
    }
    cfg.keywords = kw;
  }
  cfg.sources.custom = sanitizeCustom(raw.sources?.custom);
  cfg.sources.enabled = [...new Set(cfg.sources.enabled.filter((id) => ID.test(id)))];
  cfg.theme.perSource = {};
  if (isObj(raw.theme?.perSource)) {
    for (const [id, on] of Object.entries(raw.theme.perSource)) if (ID.test(id) && typeof on === 'boolean') cfg.theme.perSource[id] = on;
  }
  if (!FLAVORS.includes(cfg.theme.flavor)) cfg.theme.flavor = defaults.theme.flavor;
  if (!ACCENTS.includes(cfg.theme.accent)) cfg.theme.accent = defaults.theme.accent;
  if (cfg.theme.background && !HEX.test(cfg.theme.background)) cfg.theme.background = '';
  if (cfg.theme.text && !HEX.test(cfg.theme.text)) cfg.theme.text = '';
  try {
    if (cfg.polling.timezone) new Intl.DateTimeFormat('en-US', { timeZone: cfg.polling.timezone });
  } catch {
    cfg.polling.timezone = defaults.polling.timezone;
  }
  if (cfg.polling.dayEndHour <= cfg.polling.dayStartHour) {
    cfg.polling.dayStartHour = defaults.polling.dayStartHour;
    cfg.polling.dayEndHour = defaults.polling.dayEndHour;
  }

  // Version 1 configs had different scoring weights; adopt the new defaults once.
  if (!(Number(raw.version) >= 2)) {
    cfg.weights = { ...defaults.weights };
    cfg.matching = { ...defaults.matching };
    cfg.keywords = structuredClone(defaults.keywords);
  }
  cfg.version = defaults.version;
  return cfg;
}
