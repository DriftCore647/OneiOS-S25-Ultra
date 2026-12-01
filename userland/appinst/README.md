# appinst — on-device .ipa installer for the OneiOS guest

Install a **decrypted** `.ipa` on the phone, with no PC and no 7-day certificate, and get its icon on the Home Screen.
Ported from **YumikoHayamato/OneiOS PR #1** (branch `appinst-ipa-installer`, fa33d07, 2026-11-25: the design, the
two phases, the installer, the zip and Mach-O readers, the install page). This tree (2026-11-30, S25 Ultra port) adds
the parts that PR left open: the host side (xnuhost reads the trust inbox), a signer in the installer itself (no
`ldid`), the data container, the way it reaches a phone whose image has no helpers, and host tests.

> **Decrypted input only.** appinst never strips FairPlay/DRM. A Mach-O slice that is still encrypted (`cryptid=1`)
> is detected and the install is refused. Use it for apps you have the right to run: your own builds, open-source
> apps, free apps you decrypted yourself.

## Status (2026-11-30)

Built for arm64e on the Mac (Xcode 27.2, iOS 27.1 SDK, linked against the guest's iOS 27 stubs) and host-tested
(`test.sh`). **Not run in a guest yet.** Unknown until a phone boot shows it:

- whether LaunchServices takes the registration (`registerApplicationDictionary:`) from a process with these
  entitlements;
- whether containermanagerd makes the data container (else the folder is made by hand, with its metadata);
- how iOS treats an app whose CDHashes are in the owner trust module: binaries in a trust cache are platform
  binaries, so an app may get the platform sandbox instead of an app container, and an arm64-only app (most App Store
  apps) is a platform binary that is not arm64e (`docs/userland.md` 7 says iOS 27 kills arm64 *platform* binaries at
  exec; whether that holds for these is what the first test shows).

## How it works

The only thing that makes a code signature valid here is the CDHash being in a trust cache, and the guest cannot load
one (TXM takes only signed ones). But the owner trust module is ours: xnuhost gives it to the kernel at each boot. So:

1. **`appinst install FILE.ipa`**: unzip (`unzip.c`: store and deflate, no zip64, no `..`, no absolute names, an entry
   may not inflate past its size), thin every Mach-O to arm64e (else arm64), refuse an encrypted slice, re-sign each
   ad hoc with 4 KiB pages (`adsign.c`; the main executable keeps the app's own entitlements, XML and DER), write
   their CDHashes to `/private/var/oneios/trust-inbox/<bundle id>.json`, move the `.app` to
   `/private/var/containers/Bundle/Application/<new UUID>/`, write a pending marker. The bundle identifier must be a
   plain name (`[A-Za-z0-9.-]`, it names files).
2. **Restart iOS** (back to One UI, then start it again). At that boot xnuhost copies the trust inbox out of `data.img`
   and adds its CDHashes to the owner trust module (`runtime/xnuhost/src/trustinbox.rs`; one line:
   `appinst: trust inbox: N CDHashes from M apps (K files refused) in T ms`).
3. **`appinst finalize`** (the `appinst-finalize` service, each boot): the data container (MobileContainerManager,
   else `/private/var/mobile/Containers/Data/Application/<UUID>` with its metadata, owned by mobile), then the bundle
   registered with LaunchServices in place, with its container and `HOME`/`TMPDIR`. A reinstall of the same bundle
   identifier keeps the app's data container and removes the old bundle once the new one is registered.

The signer, `adsign.c`, is the port of `oneios-tool ios sign` (`tools/oneios-tool/crates/oneios-ios/src/sign.rs`):
what `codesign --force --sign - --pagesize 4096 [--entitlements] -i ID` writes, byte for byte (`test.sh` compares
with codesign: with and without entitlements, an executable and a dylib, and a signature grown past its room). It
reuses the room of the signature that is there and grows it at the end of `__LINKEDIT` when needed. Two things it
does as codesign does and `sign.rs` does not: entitlements set the code directory's exec segment flags
(`get-task-allow` → allow unsigned, `dynamic-codesigning` → JIT, ...), and a DER integer is the fewest bytes
(-128 is `80`).

## How it reaches the phone

The S25 Ultra's Data store has no helpers (`OneiOS launch policy: no /private/var/oneios/bin/oneios-init in this
seed`), and a new seed would start the store over. So appinst rides in the **boot addon** (the runtime's
`kernel/gpuaddon`, with the Metal plug-in), which the kernel writes into `/private/var/ngpu` at every boot and whose
CDHashes xnuhost trusts:

```sh
userland/appinst/build.sh                                  # out/userland/appinst/{appinst,oneios/}
oneios-tool ios addon OUT/gpuaddon --metal BUNDLE --oneios out/userland/appinst/oneios
```

`oneios/` holds `bin/appinst`, `bin/oneios-init` (userland/helpers), `services.d/appinst-{finalize,serve}.conf` and
`enabled/` for both. Hosted kernel patch 0117 starts `/private/var/ngpu/oneios/bin/oneios-init` (root
`/private/var/ngpu/oneios`) when the seed has none. The runtime package then needs **Update the kernel** in OneOS.

## Use

**From the phone:** download a decrypted `.ipa` in Safari (it lands in Files), open `http://127.0.0.1:8088/` in
Safari, pick the file, tap **Install**, then restart iOS. The page answers only requests that name it
(`Host: 127.0.0.1:8088` or `localhost:8088`) and takes an install only from itself (`Origin`), so another site open in
Safari cannot send it an `.ipa`. Uploads are held in memory up to 1 GiB; bigger ones from a shell.

**From a shell:** `/private/var/ngpu/oneios/bin/appinst install /path/to/app.ipa`, then restart iOS.

Logs: `/private/var/ngpu/oneios/log/appinst-{finalize,serve}.log`; services' state in
`/private/var/ngpu/oneios/state/status`.

## Build and test

```sh
userland/appinst/build.sh [OUT_DIR]        # default out/userland/appinst; scripts/ios toolchain, oneios-tool ios sign
userland/appinst/test.sh                   # host tests (macOS: codesign is the reference)
```

Not done: uninstall (remove the bundle, `unregisterApplication:`, the inbox file and the `installed/` record by hand).
