// Checks what a page or feed handed back before any of it is stored (NM-A10). Pure: no Electron.
// The extractor runs inside a web page, so a page (or a feed) decides what it returns. Without
// this, one page of 100 KB links, repeated every check, could fill the disk and slow every check.
import { cleanHeadline } from '../textClean';
import { tabUrl } from './index';
import type { ExtractionResult, RawHeadline, SourceDef } from './types';

const MAX_TEXT = 300;
const MAX_URL = 2000;
const MAX_REASON = 100;
export const MAX_PREVIEW = 400;

const text = (v: unknown, max: number) => (typeof v === 'string' ? v.slice(0, max) : '');
const finite = (v: unknown, fallback: number) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : fallback);

/** Only well-formed headlines with a normal-length https link on the source's own site, at most maxHeadlines of them. Never throws. */
export function sanitizeExtraction(result: unknown, source: SourceDef): ExtractionResult {
  const r = (result && typeof result === 'object' ? result : {}) as { headlines?: unknown; login?: unknown };
  const headlines: RawHeadline[] = [];
  for (const raw of Array.isArray(r.headlines) ? r.headlines : []) {
    if (headlines.length >= source.maxHeadlines) break;
    if (!raw || typeof raw !== 'object') continue;
    const h = raw as Record<string, unknown>;
    const { headline, opinion } = cleanHeadline(text(h.headline, MAX_TEXT));
    if (!headline || typeof h.url !== 'string' || h.url.length > MAX_URL) continue;
    const url = tabUrl(source, h.url);
    if (!url) continue;
    headlines.push({
      headline,
      dek: text(h.dek, MAX_TEXT),
      url,
      position: finite(h.position, headlines.length + 1),
      fontSize: finite(h.fontSize, 0),
      live: h.live === true,
      ...(h.breaking === undefined ? {} : { breaking: h.breaking === true }),
      ...(h.opinion === undefined && !opinion ? {} : { opinion: opinion || h.opinion === true }),
    });
  }
  const l = (r.login && typeof r.login === 'object' ? r.login : {}) as { loggedIn?: unknown; reason?: unknown };
  return { headlines, login: { loggedIn: typeof l.loggedIn === 'boolean' ? l.loggedIn : null, reason: text(l.reason, MAX_REASON) } };
}
