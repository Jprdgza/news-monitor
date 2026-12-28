// The app's own pages are served from app://news-monitor/ instead of file:// (NM-A16). A file:// page
// shares its scheme with every file on the Mac, and needed an Electron fuse that gives such pages extra
// powers. This origin has only the fixed list of files below. Pure: no Electron.
import fs from 'node:fs';
import path from 'node:path';

export const APP_SCHEME = 'app';
export const APP_ORIGIN = `${APP_SCHEME}://news-monitor`;

const TYPES = { html: 'text/html', css: 'text/css', js: 'text/javascript' } as const;
const FILES = new Set(['index.html', 'popover.html', 'styles.css', 'popover.css', 'common.js', 'renderer.js', 'popover.js']);

export const appUrl = (file: string) => `${APP_ORIGIN}/${file}`;

/** The listed file this exact URL names, or null. No queries, encodings or paths, so nothing to traverse. */
export function appFile(url: string): string | null {
  const name = url.startsWith(`${APP_ORIGIN}/`) ? url.slice(APP_ORIGIN.length + 1) : '';
  return FILES.has(name) ? name : null;
}

/** Is this one of the app's own pages? */
export const isAppPage = (url: string) => /^(index|popover)\.html$/.test(appFile(url) ?? '');

/** Answer a request for one of the app's own files from `dir`. */
export async function serveApp(url: string, method: string, dir: string): Promise<Response> {
  const name = appFile(url);
  if (!name || method !== 'GET') return new Response(null, { status: 404 });
  const body = await fs.promises.readFile(path.join(dir, name));
  const type = TYPES[name.split('.')[1] as keyof typeof TYPES];
  return new Response(new Uint8Array(body), { headers: { 'content-type': `${type}; charset=utf-8`, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' } });
}
