// Tiny logger: writes to stdout and to <userData>/logs/news-monitor.log (rotated at ~5 MB).
import { app, shell } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import { redactUrls } from './netGuard';

export const logPath = () => path.join(app.getPath('userData'), 'logs', 'news-monitor.log');

let fixedModes = false;

function write(level: string, msg: string) {
  // No query strings or fragments in the log, wherever a URL comes from (NM-27).
  const line = `${new Date().toISOString()} [${level}] ${redactUrls(msg)}`;
  console.log(line);
  try {
    const file = logPath();
    // Owner-only, like the other data files: the log names sources, headlines and page hosts (NM-15).
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    if (fs.existsSync(file) && fs.statSync(file).size > 5_000_000) fs.renameSync(file, file + '.old');
    fs.appendFileSync(file, line + '\n', { mode: 0o600 });
    if (!fixedModes) {
      fixedModes = true; // files made by older versions were world-readable
      fs.chmodSync(path.dirname(file), 0o700);
      for (const f of [file, file + '.old']) if (fs.existsSync(f)) fs.chmodSync(f, 0o600);
    }
  } catch {
    /* logging must never crash the app */
  }
}

export const log = {
  info: (m: string) => write('INFO', m),
  warn: (m: string) => write('WARN', m),
  error: (m: string) => write('ERROR', m),
};

export function openLogFile() {
  shell.openPath(logPath());
}
