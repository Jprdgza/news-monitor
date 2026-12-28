// Which signature a packaged build must carry (NM-A08). Empty here: scripts/pin-signing.js writes the
// real certificate hash into dist/ while packaging. Never fill it in by hand: a wrong hash locks
// everyone out of the app.
export interface SigningPin {
  identifier: string;
  /** SHA-1 of the signing certificate, as `security find-identity` prints it, or '' for an ad hoc build. */
  certificate: string;
}
export const SIGNING_PIN: SigningPin = { identifier: 'local.newsmonitor.app', certificate: '' };
