# Password Manager for Android/Brave (`pmaf/`)

Independent Android autofill app built as a new GN target inside a brave-core
fork. Joins the user's Brave Sync chain as another device and acts as the
system autofill service backed by the synced vault.

**Not affiliated with or endorsed by Brave Software.** Own signing key, own
branding, nominative use of the Brave name only.

## Ground rules

- Everything lives under `//pmaf`; **zero edits to upstream files** — new GN
  targets only, built by explicit target name. Keeps monthly rebases
  conflict-free.
- Package: `app.passwordsforbrave.android`. Launcher label: *Passwords for
  Brave*.

## Verification status
- **Verified on a real device** (Android 16, arm64): installs, launches,
  onboarding → main menu, add entry → persists (Keystore-encrypted) → lists,
  unlock gate via device credential, password reveal via Show.
- Built against **Chromium 159.0.8154.34** (brave-core v1.102.55's pin).
- APK: `out/android_pmaf_arm64_arm64/apks/PasswordsForBrave.apk`.
- JNI: raw JNI only (no jni_zero/base-android helpers); `JNI_OnLoad`
  registers all natives (version script exports only JNI_OnLoad).

## Building

Prerequisite: a synced brave-core checkout for the Android target (see
`tools/bootstrap_brave_env.sh`). Then:

```sh
# from src/ (chromium root)
../brave/build/gn/gn gen out/Release --args='target_os="android" target_cpu="arm64" is_debug=false'
ninja -C out/Release //pmaf:all
# APK: out/Release/apks/PasswordsForBrave.apk
```

## Layout

| Path          | Contents                                                        |
|---------------|-----------------------------------------------------------------|
| `core/`       | C++ vault (Chromium `LoginDatabase`), Keystore crypto, seed store |
| `jni/`        | Manual-symbol JNI facade (stable across rebases)                 |
| `android/`    | `android_apk` target, manifest, resources, Java app             |
| `tools/`      | Phase-0 environment bootstrap and build scripts                 |

## Status

- **Phase 1 (offline vault)**: implemented — vault CRUD/search/query-by-origin
  over Chromium's `LoginDatabase`, session lock with biometric/device-credential
  gating, auto-lock timeout.
- **Phase 3 (autofill, fill-only)**: implemented — `AutofillService` with the
  credential-classification parser (three-layer detection adapted from
  brave-core PR #35567, MPL-2.0 headers preserved), on-device
  Digital Asset Links matching (`assetlinks.json`) instead of Google's
  affiliation service, `setAuthentication` unlock-before-first-fill.
- **Phase 2/4 (sync)**: seed custody (Keystore-wrapped 24/25-word code) and
  pairing UI implemented; the sync engine adapter (`syncer::BraveSyncServiceImpl`
  + password bridge) is gated behind `pmaf_enable_sync` and developed against
  the pinned tree — this is the plan's top risk and schedule buffer.

## Security posture

- Seed never leaves the device, never logged, stored wrapped by a
  non-exportable Android Keystore AES-256-GCM key.
- Vault screens set `FLAG_SECURE`; autofill popups show masked passwords.
- Network: sync endpoint (Phase 2) + `/.well-known/assetlinks.json` fetches.
  No analytics, no Play-services dependency.
- Vault values at rest use Chromium's per-platform password encryption exactly
  as brave-core for Android does; Keystore-wrapping of values is revisited in
  Phase 5 alongside sync.
