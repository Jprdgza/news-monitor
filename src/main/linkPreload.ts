// Session preload for site tabs (NM-32). It runs in Electron's isolated world in every frame, before
// the page's own scripts, and reports only what the user really did:
// - in the top-level page: the absolute URL of a link the user clicked (click or middle click) or
//   pressed Enter on;
// - in an iframe: that the user clicked in it. The main process uses this only when the frame is an
//   identity provider's own (a "Sign in with Google" button), and ignores it for any other frame.
// Events a script makes up (`isTrusted` false) are ignored. The main process decides what each report
// allows; see LinkGate in securityCore.ts.
(() => {
  const { ipcRenderer } = require('electron');
  const top = window.top === window;

  /** The first link in the event's path (shadow DOM included), as an absolute URL. */
  const linkIn = (path: EventTarget[]): string | null => {
    for (const t of path) {
      if (!(t instanceof Element)) continue;
      const tag = t.localName;
      if (tag !== 'a' && tag !== 'area') continue;
      const raw = t.getAttribute('href') ?? t.getAttribute('xlink:href');
      if (raw === null) continue;
      try {
        return new URL(raw, document.baseURI).href;
      } catch {
        return null;
      }
    }
    return null;
  };

  const report = (path: EventTarget[]) => {
    try {
      if (!top) return ipcRenderer.send('nm-link:frame-click');
      const href = linkIn(path);
      if (href) ipcRenderer.send('nm-link:clicked', href);
    } catch {
      /* the page went away */
    }
  };

  const onClick = (e: MouseEvent) => {
    if (e.isTrusted) report(e.composedPath());
  };
  window.addEventListener('click', onClick, true);
  window.addEventListener('auxclick', onClick, true);
  window.addEventListener(
    'keydown',
    (e) => {
      if (!e.isTrusted || e.key !== 'Enter') return;
      const path: EventTarget[] = [];
      for (let el: Element | null = document.activeElement; el; el = el.parentElement) path.push(el);
      report(path);
    },
    true
  );
})();
