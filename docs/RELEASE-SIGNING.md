# Signing releases (update signatures)

News Monitor checks each update's signature before it opens the DMG. The app carries the **public** key
(`src/main/updateKey.ts`). The **private** key lives only in your login Keychain. It is never a file in
this repo and is never committed.

## One-time setup

1. Make the key and put it straight into your Keychain. The first command prints the private key once, as
   one line of text. Copy it, run the second command, and paste it at the prompt (`security` asks for it
   because `-w` is last).

   ```sh
   node -e "const c=require('crypto');console.log(c.generateKeyPairSync('ed25519').privateKey.export({type:'pkcs8',format:'der'}).toString('base64'))"
   security add-generic-password -a "$USER" -s news-monitor-update-signing-key -T "" -w
   clear
   ```

   `-T ""` trusts no program, so every later read of the key shows a Keychain prompt you have to allow.
   Don't use `-T /usr/bin/security`: that lets any program running as you read the key silently by
   calling `security find-generic-password -w`, and sign a fake update with it.

2. Back the key up somewhere only you can reach, such as your password manager, under the same name.
   If it's lost, the app can't verify new updates and everyone has to install the next version by hand.

3. Put the public key into the app:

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

```sh
npm run dist
security find-generic-password -a "$USER" -s news-monitor-update-signing-key -w | node scripts/sign-release.js release/*.dmg
```

Upload each `.dmg` **and** its `.dmg.sig` to the GitHub release. The script refuses to sign if your
Keychain key doesn't match the public key in the app, and it signs the version from `package.json`.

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
