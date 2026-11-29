// RSS parsing (pure, unit-tested). A small linear scanner instead of an XML parser: feeds are
// simple, and this avoids pulling a parser into the app. No regex may backtrack over the whole feed.
import { isHttpUrl } from './configCore';
import type { RawHeadline } from './sources/types';

export interface FeedSource {
  livePattern: string;
  /** The source's own sites. Feed links elsewhere are dropped (NM-02). */
  hosts: string[];
}

/**
 * A feed item's link is kept only if it is https and on one of the source's own hosts.
 * Stories are later opened in the source's signed-in session (previews run in a hidden window
 * with that session's cookies), so a feed must not be able to point them at a LAN address,
 * localhost or someone else's site.
 */
export function isOwnArticleUrl(s: FeedSource, url: string): boolean {
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' || u.username || u.password || u.port) return false;
    const host = u.hostname.toLowerCase();
    return s.hosts.some((h) => host === h || host.endsWith('.' + h));
  } catch {
    return false;
  }
}

export const isLiveUrl = (s: FeedSource, url: string) => {
  try {
    return new RegExp(s.livePattern, 'i').test(url);
  } catch {
    return false;
  }
};

export function decodeEntities(s: string): string {
  return s
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => safeChar(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, n) => safeChar(Number(n)))
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

function safeChar(code: number): string {
  return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
}

/** Longest tag body we decode. Headlines and deks are cut to 300 characters anyway. */
const MAX_TAG_CHARS = 4000;
/** Longest item we look inside. Real items are a few kilobytes. */
const MAX_ITEM_CHARS = 50_000;
export const MAX_ITEMS = 20;

const isTagEnd = (c: string | undefined) => c === '>' || c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '/';

/**
 * Finds `<name ...>` at or after `from` in `lower` (an already lower-cased copy of the text),
 * skipping longer names such as <items> for <item>. Returns the index of '<', or -1.
 */
function findOpen(lower: string, name: string, from: number): number {
  const needle = '<' + name;
  for (let i = lower.indexOf(needle, from); i !== -1; i = lower.indexOf(needle, i + needle.length)) {
    if (isTagEnd(lower[i + needle.length])) return i;
  }
  return -1;
}

/**
 * The items of a feed, first to last, at most `max`. Linear in the size of the feed: the old
 * lazy regex restarted at every unclosed <item>, which froze the app on a hostile feed (NM-03).
 */
export function feedItems(xml: string, max = MAX_ITEMS): string[] {
  const lower = xml.toLowerCase();
  const out: string[] = [];
  let pos = 0;
  while (out.length < max) {
    const open = findOpen(lower, 'item', pos);
    if (open === -1) break;
    const close = lower.indexOf('</item>', open);
    if (close === -1) break;
    out.push(xml.slice(open, Math.min(close + 7, open + MAX_ITEM_CHARS)));
    pos = close + 7;
  }
  return out;
}

/** Text of the first <name>…</name> in an item, decoded. Linear, and capped before decoding. */
function tag(item: string, name: string): string {
  const lower = item.toLowerCase();
  const open = findOpen(lower, name, 0);
  if (open === -1) return '';
  const gt = lower.indexOf('>', open);
  if (gt === -1) return '';
  const close = lower.indexOf('</' + name + '>', gt);
  if (close === -1) return '';
  return decodeEntities(item.slice(gt + 1, Math.min(close, gt + 1 + MAX_TAG_CHARS)));
}

export function parseFeed(xml: string, source: FeedSource, into: RawHeadline[], seen: Set<string>) {
  for (const item of feedItems(xml)) {
    const url = tag(item, 'link');
    const headline = tag(item, 'title');
    if (!url || !headline || !isHttpUrl(url) || !isOwnArticleUrl(source, url) || seen.has(url)) continue;
    seen.add(url);
    into.push({
      headline: headline.slice(0, 300),
      dek: tag(item, 'description').slice(0, 300),
      url,
      position: into.length + 1,
      fontSize: 0,
      live: isLiveUrl(source, url),
    });
  }
}

