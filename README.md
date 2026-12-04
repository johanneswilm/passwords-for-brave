# Passwords for Brave

An Android password manager that plugs into the **Brave Sync chain**: your
Brave browser's passwords sync to this app's local vault, and the app
registers as the system autofill service to fill and save credentials on
the phone.

While waiting for Brave's [final implementation](https://github.com/brave/brave-browser/issues/24618)
of registering as an autofill service on Android, this is a quickly
thrown together, vibe-coded utility that lets you use your Brave password
storage as an Android password manager. It is experimental, unsupported,
and not affiliated with Brave Software.

## What it does

- **Joins a Brave Sync chain** (QR / 24-word seed). Implements the Brave
  sync protocol: seeded key-pair auth, syncer GetUpdates/Commit against
  the Brave sync server, Nigori-encrypted PASSWORDS data type.
  Enter the 24-word seed **without** the optional expiry word.
- **Stores credentials in a local `Login Data` database** (the Chromium
  password store schema), encrypted at rest and gated behind a device
  credential unlock (biometric / PIN).
- **Fills credentials system-wide** as an `AutofillService`: web origins
  match by host; native apps match their `android://<cert>@package`
  realm, and sites that authorize an app via Digital Asset Links
  (`delegate_credential`) also get fill in that app.
- **Saves submitted forms** (web and native apps) into the vault; saves
  are committed to the sync chain and appear in your Brave desktop
  browser on the next cycle.
- The vault UI can list, add, edit and delete entries.

## Known limitations

- Chromium-based browsers (Chrome, Brave) do not consume third-party
  autofill services on Android — use Firefox or native apps to test fill.
- Passwords data type only; bookmarks and other types are not selected.
- No password generation, no CSV import/export (yet).
- Pairing requires reaching the Brave sync server (`brave_sync` network
  context), so desktop Brave must be online at the same time when you
  join a chain.

## Layout

- `pmaf/` — the whole app (GN targets under `//brave/pmaf`): native C++
  (sync engine glue, vault, JNI) + Java app layer (autofill service,
  vault UI, unlock).
- `patches/brave-core.patch` — changes to `src/brave` (build-graph hook,
  passwords-only sync defaults, plaster `.yaml` files documenting the
  Chromium guards below).
- `patches/chromium-guards.patch` — the Chromium-side edits: null
  `IdentityManager` guards for the no-signin standalone embedder, Java
  bridge guards (`IsJavaAvailable`), and the CRLF-safe sync auth header
  (`AddHeadersFromString`).

## Building

Pinned to **Brave core v1.102.55 / Chromium 159.0.8154.34**; the patches
are plain hunks and may need refresh on newer checkouts (the `.yaml`
files in `brave-core.patch` help rebases via
`python3 src/brave/tools/cr/plaster.py`).

1. Set up a normal Brave Android checkout (see the Brave Android build
   docs): `src/` with Chromium and `src/brave` checked out at the pinned
   tag, generated for Android arm64.
2. Apply the patches:
   ```bash
   git -C src/brave apply patches/brave-core.patch
   git -C src      apply patches/chromium-guards.patch
   cp -r pmaf src/brave/pmaf
   ```
3. Build the app target from your normal Brave Android output dir:
   ```bash
   autoninja -C src/out/<your_dir> brave/pmaf:pmaf
   ```
   The APK lands in `src/out/<your_dir>/apks/PasswordsForBrave.apk`.
   Sync needs a `brave_services_key` set in `args.gn` — Brave's Android
   builds embed the same client key Brave ships with.

A prebuilt APK for the current state is attached to the latest
[release](releases).

## Privacy

Credentials live only in the app's private `Login Data` file; the sync
engine talks to the Brave sync server (passwords are end-to-end
encrypted with the chain key — the server never sees plaintext).

## License

MPL-2.0, matching brave-core. Contains work derived from / structured
after brave-core sync and the draft BraveAutofillServiceImpl Android
service (brave/brave-core#35567), MPL-2.0.

## Thanks

The discussion in [brave/brave-browser#24618](https://github.com/brave/brave-browser/issues/24618)
motivated this stopgap:
@fallaciousreasoning @akakou @bsclifton @Chiramisudo @dawid-niedzwiecki
@deeppandya @donkeys-nuts69 @dtgay @johanneswilm @kabilan-dt @kbuilds
@Markiz-von-schnitzel @mat926 @Saarsk @scheldon1985 @SergeyZhukovsky
@TheABvolt @xusism
