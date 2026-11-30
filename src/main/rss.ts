// Fallback: read a source's public RSS feeds when front-page extraction fails.
// Positions are feed order, which is a much weaker signal than page placement.
import { session } from 'electron';
import { partitionFor, type RawHeadline, type SourceDef } from './sources';
import { parseFeed } from './rssParse';
import { log } from './log';
import { fetchFollowingSafely, pinnedFetch, readCapped, redactUrl } from './netGuard';

export { readCapped } from './netGuard';

const MAX_BYTES = 3_000_000;

export async function fetchRss(source: SourceDef): Promise<RawHeadline[]> {
  const ses = session.fromPartition(partitionFor(source.id));
  const out: RawHeadline[] = [];
  const seen = new Set<string>();
  for (const feed of source.rssFeeds) {
    try {
      // Every feed connects only to the public addresses it checked (NM-22, NM-29), without cookies,
      // and every redirect is checked (NM-24).
      const res = await fetchFollowingSafely(feed, { fetch: pinnedFetch({ userAgent: ses.getUserAgent() }), allowedHosts: source.hosts, signal: AbortSignal.timeout(20_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const xml = await readCapped(res, MAX_BYTES);
      parseFeed(xml, source, out, seen);
    } catch (err) {
      log.warn(`${source.short} RSS ${redactUrl(feed)} failed: ${err}`);
    }
  }
  return out;
}
