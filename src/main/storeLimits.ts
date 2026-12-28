// How much history is kept (NM-A10). Pure: no Electron.
import type { Story } from './store';

export const KEEP_DAYS = 45;
export const MAX_PER_SOURCE = 5_000;
export const MAX_STORIES = 20_000;
/** Links kept per story; a story gets a new one each time its page moves. */
export const MAX_STORY_URLS = 50;
const DAY = 86_400_000;

/**
 * Stories seen in the last 45 days, at most 5,000 per source and 20,000 in all. The ones seen longest
 * ago go first; a story alerted in the last 7 days always stays, so its alert still opens.
 * Returns the same array when nothing has to go.
 */
export function limitStories(stories: Story[], now: number): Story[] {
  const recent = stories.filter((s) => s.lastSeen >= now - KEEP_DAYS * DAY);
  const perSource = new Map<string, number>();
  for (const s of recent) perSource.set(s.sourceId, (perSource.get(s.sourceId) ?? 0) + 1);
  if (recent.length <= MAX_STORIES && [...perSource.values()].every((n) => n <= MAX_PER_SOURCE)) {
    return recent.length === stories.length ? stories : recent;
  }
  const alerted = (s: Story) => (s.alertedAt ?? s.dryRunAlertedAt ?? 0) >= now - 7 * DAY;
  const keep = new Set<Story>();
  const used = new Map<string, number>();
  const take = (s: Story) => {
    keep.add(s);
    used.set(s.sourceId, (used.get(s.sourceId) ?? 0) + 1);
  };
  recent.filter(alerted).forEach(take);
  for (const s of recent.filter((x) => !keep.has(x)).sort((a, b) => b.lastSeen - a.lastSeen)) {
    if (keep.size >= MAX_STORIES) break;
    if ((used.get(s.sourceId) ?? 0) < MAX_PER_SOURCE) take(s);
  }
  return recent.filter((s) => keep.has(s)); // original order
}

/** The alert log without lines older than 45 days (or unreadable ones). Same string if nothing changed. */
export function limitAlertLog(text: string, now: number): string {
  const lines = text.split('\n').filter(Boolean);
  const kept = lines.filter((line) => {
    try {
      return Date.parse(JSON.parse(line).time) >= now - KEEP_DAYS * DAY;
    } catch {
      return false;
    }
  });
  return kept.length === lines.length ? text : kept.map((l) => l + '\n').join('');
}
