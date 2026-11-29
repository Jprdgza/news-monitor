// Network checks shared by everything that fetches or loads a URL chosen by config (custom
// sources) or by a server (redirects). No Electron imports, so it can be unit-tested.
import dns from 'node:dns';
import { isPublicHttpUrl, resolvesToPublicIps } from './configCore';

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

/** A URL fit for the log: origin and path only, never the query or fragment, which can hold tokens (NM-27). */
export function redactUrl(u: string): string {
  try {
    const url = new URL(u);
    if (url.origin === 'null') return `${url.protocol}…`;
    return url.origin + url.pathname;
  } catch {
    return '<invalid url>';
  }
}

/** Redact every http(s) URL inside a message, such as an error that quotes the URL it failed on. */
export function redactUrls(text: string): string {
  return text.replace(/\bhttps?:\/\/[^\s'"<>`]+/gi, (m) => {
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
