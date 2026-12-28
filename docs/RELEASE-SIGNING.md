# Signing releases (update signatures)

News Monitor checks each update's signature before it opens the DMG. The app carries the **public** key
(`src/main/updateKey.ts`). The **private** key lives only in your login Keychain. It is never a file in
this repo and is never committed.

## One-time setup

1. Make the key and put it straight into your Keychain, in one step:

   ```sh
   node scripts/make-signing-key.js
   ```

   The script generates the key and hands it to `security -i` on standard input, so the private key never
   appears on the screen, in the clipboard, in a file or in a command-line argument (which other programs
   can read with `ps`). It refuses to overwrite an existing item, and it prints only the public key.
   To try it first, use a throwaway name (`--name nm-signing-test`), then delete that item with
   `security delete-generic-password -a "$USER" -s nm-signing-test`.

   The item is added with `-T ""`, which trusts no program, so every later read of the key shows a Keychain
   prompt you have to allow. Check this once in Keychain Access (the item's Access Control tab lists no
   allowed apps). Don't use `-T /usr/bin/security`: that lets any program running as you read the key
   silently by calling `security find-generic-password -w`, and sign a fake update with it.

2. Back the key up somewhere only you can reach, such as your password manager, under the same name.
   If it's lost, the app can't verify new updates and everyone has to install the next version by hand.

3. Put the public key into the app. The script above printed it; to print it again later:

   ```sh
   security find-generic-password -a "$USER" -s news-monitor-update-signing-key -w | node scripts/sign-release.js --public-key
   ```

   Paste the printed `-----BEGIN PUBLIC KEY----- ...` block into `src/main/updateKey.ts`, keeping the line
   breaks as `\n`, or as a template string:

   ```ts
   export const UPDATE_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
   MCowBQYDK2VwAyEA...
   -----END PUBLIC KEY-----`;
   ```

   Commit that file. The public key is not a secret.

## Every release

Empty `release/` first (move it to the Trash), so no DMG from an older version is left in it. Then:

```sh
npm run dist
security find-generic-password -a "$USER" -s news-monitor-update-signing-key -w | node scripts/sign-release.js release/*.dmg
```

Upload each `.dmg` **and** its `.dmg.sig` to the GitHub release. The script refuses to sign if your
Keychain key doesn't match the public key in the app, and it signs the version from `package.json`.
It also refuses any DMG that isn't named `News-Monitor-<that version>-arm64.dmg` or `-x64.dmg`, and then signs
nothing at all. The app applies the same rule: it only downloads the DMG named after the release's own version.

Then put the new SHA-256 sums in the README's download table and in the release notes, for people installing
for the first time (they have no app yet to check the signature):

```sh
shasum -a 256 release/*.dmg
```

## What changes for users

- The first version with a key set has to be installed by hand once, because older versions can't check
  signatures.
- From then on, clicking **Download** has the app fetch the DMG, check its signature, and open it only if
  it matches. A release with no `.sig`, or a wrong one, is refused with a message, and the current version
  keeps working.
- A signature covers the file, its name and its version. An old signed DMG can't be passed off as a newer
  version, and the Intel and Apple-silicon builds can't be swapped.

## Later: Developer ID

A Developer ID certificate and notarization would let macOS itself check the app, and would keep the
Keychain from asking again after each update. With that in place, the installer should also stop removing
the quarantine flag (`replaceInstalled` in `src/main/update.ts`).
