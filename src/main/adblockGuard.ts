// Limits what the ad blocker may do in a page (pure, unit-tested). Security review findings NM-06, NM-11 and NM-A11.
//
// The blocker's filter lists and resources.json are downloaded from GitHub at run time. Its
// stock IPC handler would run "scriptlets" from those files as JavaScript in the page's main world
// (every signed-in news page), insert CSS into the top page even when a third-party iframe asked,
// and trust a URL the page itself reports. This wrapper keeps cosmetic CSS and drops the rest.

export interface CosmeticSender {
  mainFrame: unknown;
  insertCSS(css: string, options?: { cssOrigin?: 'user' | 'author' }): unknown;
}

export interface CosmeticEvent {
  frameId: number;
  processId: number;
  senderFrame: { url: string } | null | undefined;
  sender: CosmeticSender;
}

/**
 * Turn an incoming inject-cosmetic-filters call into a safe one, or null to ignore it.
 * Only the top frame is served (the blocker would apply a sub-frame's rules to the top page),
 * the URL comes from the frame itself rather than from the page, and the event handed to the
 * blocker can insert CSS but cannot run JavaScript.
 */
export function guardCosmeticRequest(e: CosmeticEvent): { url: string; event: Omit<CosmeticEvent, 'senderFrame'> & { sender: CosmeticSender & { executeJavaScript(code: string, userGesture?: boolean): Promise<unknown> } } } | null {
  const frame = e.senderFrame;
  if (!frame || frame !== e.sender.mainFrame) return null;
  if (!/^https?:\/\//i.test(frame.url)) return null;
  return {
    url: frame.url,
    event: {
      frameId: e.frameId,
      processId: e.processId,
      sender: {
        mainFrame: e.sender.mainFrame,
        // Hiding rules only: other CSS could read what you type or put text in the page (NM-A11).
        insertCSS: (css, options) => {
          const safe = hideOnlyCss(css);
          return safe ? e.sender.insertCSS(safe, options) : undefined;
        },
        executeJavaScript: async () => undefined, // scriptlets from downloaded lists never run
      },
    },
  };
}

const HIDE = /^\s*display\s*:\s*none\s*!\s*important\s*;?\s*$/i;

/**
 * Only the rules of `css` that hide something: `selectors { display: none !important }`, written out
 * again from the selectors alone (NM-A11). A filter list can also carry `:style(...)` rules, and CSS such
 * as `input[value^="a"]{background:url(https://…/a)}` sends out what is typed, letter by letter.
 * A rule with any other property, an @, a url( or a comment is dropped. If the text can't be split
 * into rules for certain (unbalanced braces, brackets or quotes), nothing is kept.
 */
export function hideOnlyCss(css: unknown): string {
  if (typeof css !== 'string') return '';
  const out: string[] = [];
  let start = 0; // of the current selector or block
  let selector: string | null = null; // set while inside a block
  let drop = false; // this rule has something that never belongs in a hiding rule
  let depth = 0; // open ( and [
  for (let i = 0; i < css.length; i++) {
    const c = css[i];
    if (c === '\\') {
      i++; // an escaped character, brace or quote included
      if (i >= css.length || css[i] === '\n') return '';
    } else if (c === '"' || c === "'") {
      for (i++; i < css.length && css[i] !== c; i++) {
        if (css[i] === '\\') i++;
        else if (css[i] === '\n' || css[i] === '\r' || css[i] === '\f') return ''; // a broken string: browsers end it here
      }
      if (i >= css.length) return '';
    } else if (c === '/' && css[i + 1] === '*') {
      const end = css.indexOf('*/', i + 2);
      if (end < 0) return '';
      drop = true;
      i = end + 1;
    } else if (c === '(' || c === '[') {
      depth++;
    } else if (c === ')' || c === ']') {
      if (--depth < 0) return '';
    } else if (c === '{') {
      if (depth || selector !== null) return ''; // nested or inside brackets
      selector = css.slice(start, i).trim();
      start = i + 1;
    } else if (c === '}') {
      if (depth || selector === null) return '';
      const ok = !drop && selector && !/[@;<]|url\(/i.test(selector) && HIDE.test(css.slice(start, i));
      if (ok) out.push(`${selector} { display: none !important; }`);
      selector = null;
      drop = false;
      start = i + 1;
    }
  }
  if (selector !== null || depth || css.slice(start).trim()) return '';
  return out.join('\n');
}

/** Empty resources.json: no remote scriptlets or redirect payloads (the blocker falls back to its built-in blanks). */
export const NO_REMOTE_RESOURCES = '{"scriptlets":[],"redirects":[]}';
