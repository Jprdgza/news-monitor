// Fallback: read a source's public RSS feeds when front-page extraction fails.
// Positions are feed order, which is a much weaker signal than page placement.
import { session } from 'electron';
import { partitionFor, type RawHeadline, type SourceDef } from './sources';
import { parseFeed } from './rssParse';
import { log } from './log';

const MAX_BYTES = 3_000_000;

/** Read a response body, giving up as soon as it passes `max` bytes instead of buffering it all first (NM-03). */
export async function readCapped(res: Response, max: number): Promise<string> {
  const declared = Number(res.headers.get('content-length'));
  if (declared > max) throw new Error('feed too large');
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => {});
      throw new Error('feed too large');
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

export async function fetchRss(source: SourceDef): Promise<RawHeadline[]> {
  const ses = session.fromPartition(partitionFor(source.id));
  const out: RawHeadline[] = [];
  const seen = new Set<string>();
  for (const feed of source.rssFeeds) {
    try {
      const res = await ses.fetch(feed, { signal: AbortSignal.timeout(20_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const xml = await readCapped(res, MAX_BYTES);
      parseFeed(xml, source, out, seen);
    } catch (err) {
      log.warn(`${source.short} RSS ${feed} failed: ${err}`);
    }
  }
  return out;
}
