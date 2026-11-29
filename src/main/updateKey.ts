// The public half of the key that signs News Monitor releases (Ed25519, PEM).
// While this is empty, the app still offers updates the old way: it opens the DMG in your browser.
// Once it's set, the app downloads each update itself, checks its signature against this key, and
// refuses any update that isn't signed with the matching private key. See docs/RELEASE-SIGNING.md.
// Only the PUBLIC key goes here. The private key stays in your Keychain and is never committed.
export const UPDATE_PUBLIC_KEY = '';
