// Network checks shared by everything that fetches or loads a URL chosen by config (custom
// sources) or by a server (redirects). No Electron imports, so it can be unit-tested.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Readable } from 'node:stream';
import zlib from 'node:zlib';
import { isPublicHttpUrl, isPublicIp, resolvesToPublicIps } from './configCore';

export type Lookup = (host: string, opts: { all: true; verbatim: true }) => Promise<{ address: string }[]>;

/**
 * Throws unless `url` is https, on a public-looking host name, and every address that name resolves
 * to right now is public (NM-22). Catches wildcard-DNS names such as 127.0.0.1.nip.io or
 * 192-168-1-1.sslip.io that pass any text check but lead to the Mac itself or the LAN.
 * The error message names the host only, never the full URL.
 */
export async function assertPublicHost(url: string, lookup: Lookup = dns.promises.lookup as never): Promise<void> {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error('not a valid URL');
  }
  const host = u.hostname.replace(/\.$/, '');
  if (u.protocol !== 'https:') throw new Error(`${host}: not https`);
  if (!isPublicHttpUrl(url)) throw new Error(`${host}: not a public host`);
  if (!(await resolvesToPublicIps(host, lookup))) throw new Error(`${host}: resolves to a private or local address`);
}

export type FetchLike = (url: string, init: { redirect: 'manual'; credentials: 'omit'; signal?: AbortSignal }) => Promise<Response>;

/** Redirects a feed fetch follows itself, at most (NM-24). */
export const MAX_REDIRECTS = 3;

const SECOND_LEVEL = /^(co|com|net|org|ac|gov|edu|ne|or|go)$/;

/** Rough registrable domain ("feeds.example.co.uk" → "example.co.uk"), with no public-suffix list. */
export function siteOf(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  const n = labels.length >= 3 && labels[labels.length - 1].length === 2 && SECOND_LEVEL.test(labels[labels.length - 2]) ? 3 : 2;
  return labels.slice(-n).join('.');
}

const onHost = (host: string, h: string) => host === h || host.endsWith('.' + h);

/**
 * Fetch `url` without cookies, following at most MAX_REDIRECTS redirects by hand (NM-24). Each hop
 * must be https, stay on the feed's own site or the source's hosts, and pass assertPublicHost, so a
 * feed can't bounce the request to the Mac itself or the LAN. Throws with the host only.
 */
export async function fetchFollowingSafely(
  url: string,
  o: { fetch: FetchLike; allowedHosts: string[]; lookup?: Lookup; signal?: AbortSignal }
): Promise<Response> {
  const allowed = [...o.allowedHosts.map((h) => h.toLowerCase()), siteOf(new URL(url).hostname)];
  let current = url;
  for (let hop = 0; ; hop++) {
    const res = await o.fetch(current, { redirect: 'manual', credentials: 'omit', signal: o.signal });
    const location = res.status >= 300 && res.status < 400 && res.status !== 304 ? res.headers.get('location') : null;
    if (!location) return res;
    await res.body?.cancel().catch(() => {});
    let next: URL;
    try {
      next = new URL(location, current);
    } catch {
      throw new Error('redirect to an invalid URL');
    }
    const host = next.hostname.toLowerCase().replace(/\.$/, '');
    if (hop >= MAX_REDIRECTS) throw new Error(`too many redirects (last to ${host})`);
    if (next.protocol !== 'https:') throw new Error(`redirect to ${host} refused: not https`);
    if (!allowed.some((h) => onHost(host, h))) throw new Error(`redirect to ${host} refused: another site`);
    await assertPublicHost(next.href, o.lookup);
    current = next.href;
  }
}

type Address = { address: string; family: number };
/** dns.lookup's callback form, the one Node's sockets use. A stub in tests. */
export type CallbackLookup = (host: string, opts: { all: true; verbatim: true }, cb: (err: Error | null, addrs: Address[]) => void) => void;

/**
 * Resolve `host` once and refuse unless every address is public (NM-29). The caller then connects
 * to exactly these addresses, so a DNS answer that changes after the check (rebinding) is never used.
 */
export function resolvePublic(host: string, lookup: CallbackLookup = dns.lookup as never): Promise<Address[]> {
  return new Promise((resolve, reject) =>
    lookup(host, { all: true, verbatim: true }, (err, addrs) => {
      if (err || !addrs?.length) return reject(new Error(`${host}: does not resolve`));
      if (!addrs.every((a) => isPublicIp(a.address))) return reject(new Error(`${host}: resolves to a private or local address`));
      resolve(addrs);
    })
  );
}

/** A socket lookup that only ever answers with addresses already checked, and never resolves again. */
export function pinnedLookup(addrs: Address[]): net.LookupFunction {
  return ((_host: string, opts: { all?: boolean }, cb: (...a: unknown[]) => void) => {
    if (typeof opts === 'function') [cb, opts] = [opts, {}];
    if (opts?.all) cb(null, addrs);
    else cb(null, addrs[0].address, addrs[0].family);
  }) as never;
}

/** May the theme proxy fetch this URL? https on the default port only (NM-38). */
export function isThemeFetchUrl(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' && u.port === '';
  } catch {
    return false;
  }
}

const NULL_BODY = new Set([101, 204, 205, 304]);
const DECODERS: Partial<Record<string, () => NodeJS.ReadWriteStream>> = {
  gzip: () => zlib.createGunzip(),
  'x-gzip': () => zlib.createGunzip(),
  deflate: () => zlib.createInflate(),
  br: () => zlib.createBrotliDecompress(),
};

/**
 * fetch() for one hop without cookies, that hands back a redirect as a 3xx response instead of
 * following it, and connects only to the addresses it checked (NM-29). Before, the check used
 * Node's resolver while the request resolved the name again on its own, so a rebinding DNS server
 * could answer public for the check and 127.0.0.1 for the connection. Neither feeds nor the theme
 * proxy need session cookies, so this uses Node's own http(s) with a pinned lookup.
 * https only, unless `allowHttp` (NM-38). `lookup` and `request` are stubs in tests.
 */
export function pinnedFetch(o: { userAgent?: string; lookup?: CallbackLookup; request?: typeof https.request; allowHttp?: boolean } = {}): FetchLike {
  return async (url, init) => {
    const u = new URL(url);
    // Plain http only for a caller that asks for it; none does today (NM-38).
    if (u.protocol !== 'https:' && !(o.allowHttp && u.protocol === 'http:')) throw new Error(`${u.protocol} not allowed`);
    const host = u.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!isPublicHttpUrl(url)) throw new Error(`${host}: not a public host`);
    const family = net.isIP(host);
    const addrs = family ? [{ address: host, family }] : await resolvePublic(host, o.lookup);
    if (!addrs.every((a) => isPublicIp(a.address))) throw new Error(`${host}: not a public address`);
    if (init.signal?.aborted) throw new Error('timed out');
    const request = o.request ?? (u.protocol === 'https:' ? https.request : (http.request as never));
    return new Promise<Response>((resolve, reject) => {
      const req = request(u, {
        method: 'GET',
        agent: false,
        lookup: pinnedLookup(addrs),
        signal: init.signal,
        headers: {
          accept: '*/*',
          'accept-encoding': 'gzip, deflate, br',
          ...(o.userAgent ? { 'user-agent': o.userAgent } : {}),
        },
      });
      req.on('response', (res) => {
        // A throw in here would be an uncaught exception in the main process, not a rejection (NM-A06).
        try {
          const status = res.statusCode ?? 0;
          // fetch's Response only takes 200 to 599; a server can send any three digits.
          if (status < 200 || status > 599) throw new Error(`${host}: unexpected HTTP status ${status}`);
          const headers = new Headers();
          for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) for (const x of ([] as string[]).concat(v)) headers.append(k, x);
          if (NULL_BODY.has(status) || (status >= 300 && status < 400)) {
            res.resume();
            return resolve(new Response(null, { status, headers }));
          }
          const decode = DECODERS[String(res.headers['content-encoding'] ?? '').trim().toLowerCase()];
          const stream = decode ? res.pipe(decode()) : res;
          if (decode) {
            res.on('error', (e) => (stream as unknown as Readable).destroy(e));
            headers.delete('content-encoding');
            headers.delete('content-length');
          }
          resolve(new Response(Readable.toWeb(stream as Readable) as ReadableStream<Uint8Array>, { status, headers }));
        } catch (e) {
          res.on('error', () => {}); // destroying it may still report an error
          res.destroy();
          reject(e);
        }
      });
      req.on('error', (e) => reject(init.signal?.aborted ? new Error('timed out') : e));
      req.end();
    });
  };
}

/**
 * Did this response come from a private or local address (NM-29)? Chromium reports the address it
 * actually connected to in webRequest details as `ip`, so a page whose name passed the DNS check and
 * then rebound to 127.0.0.1 or the LAN is caught before its body arrives. No `ip` (served from the
 * cache or a service worker) doesn't count.
 */
export function connectedToPrivateAddress(d: { ip?: string }): boolean {
  return typeof d.ip === 'string' && d.ip !== '' && !isPublicIp(d.ip);
}

/**
 * Does this path segment look like a token rather than a word (NM-31)? Long segments, and
 * segments of 6+ characters that mix letters and digits ("SECRET5", "a1b2c3d4", a base64 or hex
 * id). Words, numbers and dates ("section", "world", "2026", "rss.xml") stay readable.
 */
const tokenLike = (seg: string) =>
  seg.length >= 16 || (/^[A-Za-z0-9_-]{12,}$/.test(seg) && /\d/.test(seg)) || (seg.length >= 6 && /[A-Za-z]/.test(seg) && /\d/.test(seg));

/**
 * A URL fit for the log: origin and path only, never the query or fragment (NM-27), with any path
 * segment that looks like a token replaced by "…" (NM-31). URLs with no origin (file:, data:,
 * custom schemes) keep only the scheme.
 */
export function redactUrl(u: string): string {
  try {
    const url = new URL(u);
    if (url.origin === 'null') return `${url.protocol}…`;
    return url.origin + url.pathname.split('/').map((seg) => (tokenLike(seg) ? '…' : seg)).join('/');
  } catch {
    return '<invalid url>';
  }
}

/** Redact every URL inside a message, any scheme (https, wss, ftp, …), such as an error that quotes the URL it failed on. */
export function redactUrls(text: string): string {
  return text.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s'"<>`]+/gi, (m) => {
    const trail = /[),.;:!?\]]+$/.exec(m)?.[0] ?? '';
    return redactUrl(m.slice(0, m.length - trail.length)) + trail;
  });
}

/**
 * Read a response body, giving up as soon as it passes `max` bytes instead of buffering it all
 * first (NM-03, NM-28). A declared Content-Length over the cap is refused before reading.
 */
export async function readCappedBytes(res: Response, max: number): Promise<Uint8Array> {
  const declared = Number(res.headers.get('content-length'));
  if (declared > max) throw new Error('response too large');
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => {});
      throw new Error('response too large');
    }
    chunks.push(value);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

/** readCappedBytes, decoded as UTF-8 text. */
export async function readCapped(res: Response, max: number): Promise<string> {
  return new TextDecoder().decode(await readCappedBytes(res, max));
}
