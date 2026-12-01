#!/bin/bash
# Build appinst, OneiOS's on-device .ipa installer, for the iOS 27 guest (arm64e), signed ad hoc with 4 KiB pages like
# userland/helpers, and lay out the boot addon's oneios/ folder that carries it (README.md "How it reaches the phone").
#
#   userland/appinst/build.sh [OUT_DIR]        default out/userland/appinst (git-ignored)
#
# Output: OUT_DIR/appinst, OUT_DIR/cdhashes.txt, and OUT_DIR/oneios/: bin/appinst, bin/oneios-init (userland/helpers),
# services.d/appinst-{finalize,serve}.conf, enabled/appinst-{finalize,serve}. Give OUT_DIR/oneios to
# `oneios-tool ios addon OUTPUT --metal BUNDLE --oneios OUT_DIR/oneios`: the kernel writes it to /private/var/ngpu/oneios
# at every boot and (hosted 0117) starts its oneios-init when the Data seed has none.
#
# Toolchain: scripts/ios (docs/building.md section 9), as userland/helpers/build.sh: ios-clang, then `oneios-tool ios
# sign`. Host tests: userland/appinst/test.sh.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
TARGET=${ONEIOS_IOS_TARGET:-arm64e-apple-ios27.0}
WARN=(-O2 -Wall -Wextra -Wno-unused-parameter -Werror)
OUT=${1:-$REPO/out/userland/appinst}
mkdir -p "$OUT"

. "$REPO/scripts/ios/env.sh"
. "$REPO/scripts/lib/oneios-tool.sh"
oneios_tool "$REPO"
echo "appinst: SDK $IOS_SDK_VERSION ($IOS_SDK); stubs $([ -f "$IOS_TBD/usr/lib/libSystem.B.tbd" ] && echo "$IOS_TBD" || echo "none: the SDK's own"); $("$IOS_CLANG" --version | head -1)"

OBJ="$OUT/obj"
rm -rf "$OBJ"
mkdir -p "$OBJ"
for c in adsign macho unzip vm; do
  "$IOS_DIR/ios-clang" -target "$TARGET" -std=c11 "${WARN[@]}" -c "$HERE/$c.c" -o "$OBJ/$c.o"
done
for m in appinst register serve; do
  "$IOS_DIR/ios-clang" -target "$TARGET" -fobjc-arc "${WARN[@]}" -c "$HERE/$m.m" -o "$OBJ/$m.o"
done
# CommonCrypto is in libSystem; LaunchServices and MobileContainerManager are dlopen'd (register.m).
"$IOS_DIR/ios-clang" -target "$TARGET" -fobjc-arc "$OBJ"/*.o -framework Foundation -framework CoreFoundation -lz \
  -o "$OUT/appinst"
"$ONEIOS_TOOL" ios sign --identifier com.oneios.appinst --entitlements "$HERE/entitlements.plist" "$OUT/appinst" >/dev/null

# The guest's service manager, which starts appinst (userland/helpers; the Data seed on the phone has none).
"$REPO/userland/helpers/build.sh" "$OUT/helpers" >/dev/null

A="$OUT/oneios"
rm -rf "$A"
mkdir -p "$A/bin" "$A/services.d" "$A/enabled"
cp "$OUT/appinst" "$OUT/helpers/oneios-init" "$A/bin/"
chmod 0755 "$A/bin/appinst" "$A/bin/oneios-init"
for s in appinst-finalize appinst-serve; do
  cp "$HERE/services.d/$s.conf" "$A/services.d/"
  chmod 0644 "$A/services.d/$s.conf"
  echo 1 > "$A/enabled/$s"      # not empty: the kernel inflates each addon file into a buffer of its size
done

# The same reader the image build uses: fails on a file that is not signed, says the architecture and page size.
"$ONEIOS_TOOL" image tweaks cdhash "$A/bin/appinst" "$A/bin/oneios-init" | tee "$OUT/cdhashes.txt"
if grep -v -q 'arm64e pages=4096' "$OUT/cdhashes.txt"; then
  echo "build.sh: not arm64e with 4 KiB signature pages (lines above)" >&2
  exit 1
fi
echo "appinst in $OUT; the boot addon's folder in $A"
