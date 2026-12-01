// SPDX-License-Identifier: MIT
// adsign: the ad-hoc code signature appinst gives each Mach-O of an app, made in the guest itself (no ldid, no
// OpenSSL). The port of `oneios-tool ios sign` (tools/oneios-tool/crates/oneios-ios/src/sign.rs): one SHA-256 code
// directory (version 0x20400, flags adhoc, 4 KiB pages), an empty requirement set, the entitlements as XML and as DER
// when given, and an empty CMS blob: what `codesign --force --sign - --pagesize 4096 [--entitlements] -i ID` writes.
// Host test: userland/appinst/test.sh (byte for byte against codesign on a Mac).
#ifndef ONEIOS_APPINST_ADSIGN_H
#define ONEIOS_APPINST_ADSIGN_H

#include <stddef.h>
#include <stdint.h>

#define ADSIGN_CDHASH_LEN 20

// Sign the thin 64-bit Mach-O at `path` in place. It must already carry LC_CODE_SIGNATURE (every App Store binary
// does); its room is reused when the new signature fits, else grown at the end of the file (__LINKEDIT grows with it,
// as codesign_allocate does). `entitlements` is the XML property list (or NULL). On success 0 and the CDHash in
// `cdhash`; else -1 and why in `err`.
int adsign_file(const char *path, const char *identifier, const uint8_t *entitlements, size_t entitlements_len,
                uint8_t cdhash[ADSIGN_CDHASH_LEN], char *err, size_t errsz);

#endif
