// Limits what the ad blocker may do in a page (pure, unit-tested). Security review findings NM-06 and NM-11.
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
        insertCSS: (css, options) => e.sender.insertCSS(css, options),
        executeJavaScript: async () => undefined, // scriptlets from downloaded lists never run
      },
    },
  };
}

/** Empty resources.json: no remote scriptlets or redirect payloads (the blocker falls back to its built-in blanks). */
export const NO_REMOTE_RESOURCES = '{"scriptlets":[],"redirects":[]}';
