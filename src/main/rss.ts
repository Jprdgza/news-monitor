// Fallback: read a source's public RSS feeds when front-page extraction fails.
// Positions are feed order, which is a much weaker signal than page placement.
import { net, session, type Session } from 'electron';
import { Readable } from 'node:stream';
import { partitionFor, type RawHeadline, type SourceDef } from './sources';
import { parseFeed } from './rssParse';
import { log } from './log';
import { assertPublicHost, fetchFollowingSafely, readCapped, redactUrl, type FetchLike } from './netGuard';

export { readCapped } from './netGuard';

const MAX_BYTES = 3_000_000;
const NULL_BODY = new Set([101, 204, 205, 304]);

/**
 * fetch() for one hop, on the source's session but without its cookies, that hands back a
 * redirect as a 3xx response instead of following it. (ses.fetch with redirect: 'manual' only
 * throws "Redirect was cancelled", with no Location to check.)
 */
export function manualFetch(ses: Session): FetchLike {
  return (url, init) =>
    new Promise<Response>((resolve, reject) => {
      const req = net.request({ url, session: ses, useSessionCookies: false, credentials: 'omit', redirect: 'manual' });
      const abort = () => {
        req.abort();
        reject(new Error('timed out'));
      };
      if (init.signal?.aborted) return abort();
      init.signal?.addEventListener('abort', abort, { once: true });
      req.on('redirect', (status, _method, redirectUrl) => {
        req.abort();
        resolve(new Response(null, { status, headers: { location: redirectUrl } }));
      });
      req.on('response', (res) => {
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) for (const x of ([] as string[]).concat(v)) headers.append(k, x);
        const body = NULL_BODY.has(res.statusCode) ? null : (Readable.toWeb(res as unknown as Readable) as ReadableStream<Uint8Array>);
        resolve(new Response(body, { status: res.statusCode, headers }));
      });
      req.on('error', reject);
      req.end();
    });
}

export async function fetchRss(source: SourceDef): Promise<RawHeadline[]> {
  const ses = session.fromPartition(partitionFor(source.id));
  const out: RawHeadline[] = [];
  const seen = new Set<string>();
  for (const feed of source.rssFeeds) {
    try {
      // Custom feeds must resolve to public addresses (NM-22); every redirect is checked (NM-24).
      if (source.custom) await assertPublicHost(feed);
      const res = await fetchFollowingSafely(feed, { fetch: manualFetch(ses), allowedHosts: source.hosts, signal: AbortSignal.timeout(20_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const xml = await readCapped(res, MAX_BYTES);
      parseFeed(xml, source, out, seen);
    } catch (err) {
      log.warn(`${source.short} RSS ${redactUrl(feed)} failed: ${err}`);
    }
  }
  return out;
}
