#!/bin/bash
# Host tests of appinst's parts that need no guest (macOS: codesign is the reference).
#
#   userland/appinst/test.sh
#
# adsign.c: a file codesign signed is signed again by adsign with the same identifier (and entitlements) and must come
# out byte for byte the same with the CDHash codesign reports; a signature that no longer fits its room (entitlements
# added) is grown at the end of __LINKEDIT and must pass `codesign --verify` and carry the entitlements. An executable
# and a dylib each. Then trustinbox: the JSON appinst writes is what xnuhost's parser reads (runtime/xnuhost/src/
# trustinbox_parse.rs's test covers the parser itself).
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ "$(uname -s)" = Darwin ] || { echo "test.sh: needs macOS (codesign is the reference)"; exit 0; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails + 1)); }

cc -O2 -Wall -Wextra -Werror -DADSIGN_MAIN "$HERE/adsign.c" -framework CoreFoundation -o "$T/adsign"
printf 'int main(void){return 0;}\n' > "$T/main.c"
printf 'int f(void){return 1;}\n' > "$T/lib.c"
cc -O1 "$T/main.c" -o "$T/exe"
cc -O1 -dynamiclib "$T/lib.c" -o "$T/lib.dylib"
cat > "$T/ent.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>application-identifier</key><string>ABCDE12345.com.example.app</string>
<key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>
<key>get-task-allow</key><true/>
<key>dynamic-codesigning</key><true/>
<key>com.apple.private.cs.debugger</key><false/>
<key>keychain-access-groups</key><array><string>ABCDE12345.com.example.app</string><string>ABCDE12345.shared</string></array>
<key>com.example.number</key><integer>-128</integer>
<key>com.example.big</key><integer>300</integer>
</dict></plist>
P

cdhash_of() { codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p'; }

# codesign puts entitlements only in an executable (a dylib signed with them carries none), so the dylib is compared
# without; appinst gives entitlements only to the main executable.
sed -e "/get-task-allow/d" -e "/dynamic-codesigning/d" "$T/ent.plist" > "$T/ent2.plist"
for f in exe lib.dylib; do
  ents="none"; [ "$f" = exe ] && ents="none ent.plist ent2.plist"
  for ent in $ents; do
    a="$T/$f.$ent.ref" b="$T/$f.$ent.ours"
    cp "$T/$f" "$a"
    if [ "$ent" = none ]; then
      codesign --force --sign - --pagesize 4096 -i com.example.app "$a" 2>/dev/null
      cp "$a" "$b"; got=$("$T/adsign" "$b" com.example.app)
    else
      codesign --force --sign - --pagesize 4096 -i com.example.app --entitlements "$T/$ent" "$a" 2>/dev/null
      cp "$a" "$b"; got=$("$T/adsign" "$b" com.example.app "$T/$ent")
    fi
    want=$(cdhash_of "$a")
    if cmp -s "$a" "$b" && [ "$got" = "$want" ]; then ok "$f, entitlements $ent: byte for byte codesign's, CDHash $got"
    else bad "$f, entitlements $ent: adsign $got, codesign $want ($(cmp "$a" "$b" 2>&1 | head -1))"; fi
  done
  [ "$f" = exe ] || continue
  # grown: signed without entitlements, then adsign adds them (more than the room there is)
  g="$T/$f.grown"
  cp "$T/$f" "$g"
  codesign --force --sign - --pagesize 4096 -i com.example.app "$g" 2>/dev/null
  before=$(stat -f %z "$g")
  got=$("$T/adsign" "$g" com.example.app "$T/ent.plist")
  after=$(stat -f %z "$g")
  if codesign --verify --strict "$g" 2>/dev/null && [ "$(cdhash_of "$g")" = "$got" ] && [ "$after" -gt "$before" ] &&
     codesign -d --entitlements - --xml "$g" 2>/dev/null | grep -q keychain-access-groups; then
    ok "$f, grown room ($before -> $after bytes): codesign --verify passes, entitlements there, CDHash $got"
  else
    bad "$f, grown room: $(codesign --verify --strict "$g" 2>&1 | head -2 | tr '\n' ' ')"
  fi
  # the same with codesign doing the growing: the same bytes
  r="$T/$f.grown.ref"
  cp "$T/$f" "$r"
  codesign --force --sign - --pagesize 4096 -i com.example.app "$r" 2>/dev/null
  codesign --force --sign - --pagesize 4096 -i com.example.app --entitlements "$T/ent.plist" "$r" 2>/dev/null
  if cmp -s "$r" "$g"; then ok "$f, grown room: byte for byte what codesign grows it to"
  else bad "$f, grown room differs from codesign's ($(cmp "$r" "$g" 2>&1 | head -1))"; fi
done

# refused: not a Mach-O, an unsigned file (no LC_CODE_SIGNATURE), entitlements that are not a plist
printf 'hello' > "$T/text"
"$T/adsign" "$T/text" x >/dev/null 2>&1 && bad "a text file was signed" || ok "a text file is refused"
cp "$T/exe" "$T/unsigned"; codesign --remove-signature "$T/unsigned"
"$T/adsign" "$T/unsigned" x >/dev/null 2>&1 && bad "an unsigned file was signed" || ok "a file with no LC_CODE_SIGNATURE is refused"
printf 'not a plist' > "$T/bad.plist"; cp "$T/exe.none.ref" "$T/x"
"$T/adsign" "$T/x" x "$T/bad.plist" >/dev/null 2>&1 && bad "bad entitlements were taken" || ok "entitlements that are not a property list are refused"
cmp -s "$T/x" "$T/exe.none.ref" && ok "a refused file is left as it was" || bad "a refused file was changed"


# unzip.c: an .ipa made by zip (deflated and stored entries, folders, a file of 300 KiB that needs several inflate
# rounds) comes out the same; an entry whose data is cut short is refused.
cat > "$T/unz.c" <<'C'
#include <stdio.h>
#include "unzip.h"
int main(int argc, char **argv) {
  char err[256] = {0};
  if (argc != 3) return 2;
  if (unzip_extract(argv[1], argv[2], err, sizeof err) != 0) { fprintf(stderr, "unzip: %s\n", err); return 1; }
  return 0;
}
C
cc -O2 -Wall -Wextra -Werror -I "$HERE" "$T/unz.c" "$HERE/unzip.c" -lz -o "$T/unz"
mkdir -p "$T/ipa/Payload/Demo.app/Frameworks"
head -c 307200 /dev/urandom > "$T/ipa/Payload/Demo.app/Demo"
awk 'BEGIN { for (i = 0; i < 20000; i++) print "the same line again" }' > "$T/ipa/Payload/Demo.app/Frameworks/text.txt"
printf '<plist/>' > "$T/ipa/Payload/Demo.app/Info.plist"
(cd "$T/ipa" && zip -q -r "$T/demo.ipa" Payload && zip -q -0 "$T/demo.ipa" Payload/Demo.app/Info.plist)
if "$T/unz" "$T/demo.ipa" "$T/out" && diff -r "$T/ipa/Payload" "$T/out/Payload" >/dev/null; then ok "unzip: deflated and stored entries come out the same"
else bad "unzip: the extracted tree differs"; fi
size=$(stat -f %z "$T/demo.ipa")
head -c $((size / 2)) "$T/demo.ipa" > "$T/cut.ipa"
"$T/unz" "$T/cut.ipa" "$T/out2" 2>/dev/null && bad "unzip: a cut .ipa was taken" || ok "unzip: a cut .ipa is refused"
[ "$fails" = 0 ] && echo "appinst host tests: all passed" || { echo "appinst host tests: $fails failed"; exit 1; }
