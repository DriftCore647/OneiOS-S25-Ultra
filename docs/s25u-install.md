# iOS 27 on the Galaxy S25 Ultra (SM-S938B): install and make the iOS image

A community port on top of akshaynexus/OneiOS. Tested on one SM-S938B, firmware S938BXXUDDZJB (Android 17), rooted
with KernelSU. **Experimental**: it boots to the Home Screen and is
usable, with the limits listed below. Session notes with the log lines behind each claim: [s25.md](s25.md).

> No Apple file is in this repository or its release. The iOS image is made **on your phone** from Apple's own
> servers (step 3).

## What you need

- Galaxy S25 Ultra SM-S938B with root (KernelSU or Magisk), plenty of free internal storage (the iOS Data store is a 32 GiB sparse file, the image set several GB), Wi-Fi.
- The **OneOS APK** (`OneOS-0.5.103-S25U-debug.apk`, signed with the Android debug key) from this fork's release.
- A **OneiOS runtime package**: build one from this branch (step 0), or use the latest upstream release (it works on the
  S25 Ultra too, without this branch's fixes).

## 0. The runtime package (from source, on a Mac or Linux)

```sh
git clone -b s25-ultra <this fork> OneiOS && cd OneiOS
scripts/setup/get-references.sh            # the pinned sources (docs/references.md)
# the hosted kernel (docs/building.md section 4)
ALLOW_XCODE=1 ONEIOS_CRYPTO=original HOSTED_OUT=s25u kernel/build-hosted.sh
# the Metal plug-in: userland/metal/build.sh (docs/gpu.md section 7); this branch's phone sessions used the
# 624bab3 add-on built from tag v0.1.37 (s25.md, "how the 624bab3 plug-in ... is built"). Then appinst and the boot addon (userland/appinst/README.md)
userland/appinst/build.sh
tools/oneios-tool/target/release/oneios-tool ios addon out/userland/appinst/s25u.gpuaddon \
  --metal out/userland/NativeAdrenoMetal.bundle --oneios out/userland/appinst/oneios
KERNEL_DIR=$PWD/out/kernel/current-hosted-s25u METAL_DIR=$PWD/out/userland \
  ONEIOS_GPUADDON=$PWD/out/userland/appinst/s25u.gpuaddon REQUIRE_METAL=1 OUT_DIR=$PWD/out/release \
  runtime/package.sh 0.1.53-s25u
```

The whole toolchain (Xcode or the Linux cross toolchain, NDK 28.2, Rust) is in [building.md](building.md).

## 1. Install the app

Install `OneOS-0.5.103-S25U-debug.apk` (it installs over an earlier debug build of OneOS). Open it, grant root, and
open the **iOS** page.

## 2. The runtime

Give OneOS the runtime package (the upstream release's is downloaded by the app; a package you built is taken from a
file). Then tap **Update the kernel**: the runtime's kernel is prelinked on the phone with the image's Apple parts.
Every new runtime package needs **Update the kernel** again.

## 3. Make the iOS 27 image (on the phone)

Tap **Make iOS image**. OneOS downloads the pinned pieces of iOS 27.0.1 (24A446, iPhone18,2) straight from Apple's
CDN and builds the image set and the Data store on the phone (`docs/image-format.md`, "The Metal plug-in of an image
made on the phone"). It takes a while and needs Wi-Fi and the free space above. Keep the screen on.

Making a new image later starts the iOS Data store over: iOS's data is lost.

## 4. Start iOS

Tap **Activate** / **Switch to iOS**. To return to One UI at any time hold **Volume Up + Volume Down**. The S25
Ultra's defaults (`runtime/xnuhost/src/config.rs`, the S25 Ultra row): 60 Hz, Wi-Fi as `wifi=cell` (iOS's data over
the phone's own connection), camera off, three background jobs off. Settings: `/data/local/tmp/oneios/config/xnuhost.conf`
or the **Switches** screen ([switches.md](switches.md)).

Tips: in iOS's Settings > Accessibility, *Reduce Transparency* and *Reduce Motion* lighten the render server.

## 5. Installing .ipa files (appinst)

See [userland/appinst/README.md](../userland/appinst/README.md): open `http://127.0.0.1:8088/` in iOS's Safari, pick a
**decrypted** `.ipa`, then restart iOS. Built and host-tested; **not yet proven in iOS**.

## Status (2026-11-30, one phone)

| Area | State |
|---|---|
| Boot, Home Screen, touch, audio, return to One UI | work |
| Graphics glitches | mostly fixed with the 624bab3 Metal add-on; the faster rt add-on still glitches on the Adreno 830 |
| Fluidity | 30-50 fps when active, the render server 10-15 ms a frame; stutters remain |
| Heat | sessions can end on the case-temperature guard (about 46 °C) |
| Network (`wifi=cell`) | DHCP and DNS reach iOS, no TCP connection yet: no internet in iOS |
| Status-bar clock | missing at the default @3x (360 points wide); `scale=2` untested |
| appinst (.ipa) | starts (`service manager ... the boot addon's`); an install not tried yet |
| Sileo / jailbreak tools | not available |
