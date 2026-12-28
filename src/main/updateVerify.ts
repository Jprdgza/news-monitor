// Checks that a downloaded update was signed by the release key. Pure: no Electron, so it's testable.
// What gets signed is the file's SHA-256 together with the version and the file's name, so a
// signature can't be reused to pass an older release off as a newer one (a downgrade) or to swap
// the Intel and Apple-silicon builds.
import crypto from 'node:crypto';

export const SIGNATURE_SUFFIX = '.sig';

/** The only DMG name a release may use for this version and processor (NM-A07). scripts/sign-release.js has the same rule. */
export const dmgName = (version: string, arch: string) => `News-Monitor-${version}-${arch === 'arm64' ? 'arm64' : 'x64'}.dmg`;

export function updateMessage(version: string, fileName: string, sha256Hex: string): Buffer {
  return Buffer.from(`news-monitor-update-v1\n${version}\n${fileName}\n${sha256Hex}\n`, 'utf8');
}

export const sha256Hex = (bytes: Uint8Array) => crypto.createHash('sha256').update(bytes).digest('hex');

/** A usable Ed25519 public key from PEM text, or null. */
export function parsePublicKey(pem: string): crypto.KeyObject | null {
  if (!pem.trim()) return null;
  try {
    const key = crypto.createPublicKey(pem);
    return key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch {
    return null;
  }
}

/** True only if `signatureB64` is a valid signature of this exact file, name and version. */
export function verifyUpdateFile(bytes: Uint8Array, version: string, fileName: string, signatureB64: string, publicKeyPem: string): boolean {
  const key = parsePublicKey(publicKeyPem);
  if (!key) return false;
  const sig = Buffer.from(signatureB64.trim(), 'base64');
  if (sig.length !== 64) return false;
  try {
    return crypto.verify(null, updateMessage(version, fileName, sha256Hex(bytes)), key, sig);
  } catch {
    return false;
  }
}
