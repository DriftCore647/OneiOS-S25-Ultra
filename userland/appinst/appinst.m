// SPDX-License-Identifier: MIT
// appinst — on-device .ipa installer for the OneiOS guest. See appinst.h for the two-phase contract and README.md.
// Ported from YumikoHayamato/OneiOS PR #1 (fa33d07).
//
// Hard rule: the input .ipa must already be DECRYPTED. appinst never strips FairPlay/DRM. A still-encrypted
// slice (cryptid=1) is detected and the install is refused.
#import <Foundation/Foundation.h>

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "adsign.h"
#include "appinst.h"
#include "macho.h"
#include "unzip.h"

extern char **environ;

static void logln(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt);
  fprintf(stderr, "appinst: ");
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  va_end(ap);
}

static int run(const char *const argv[]) {
  pid_t pid;
  int rc = posix_spawn(&pid, argv[0], NULL, NULL, (char *const *)argv, environ);
  if (rc != 0) { errno = rc; return -1; }
  int status = 0;
  if (waitpid(pid, &status, 0) < 0) return -1;
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  return -1;
}

static int mkdirs(const char *path, mode_t mode) {
  char tmp[PATH_MAX];
  snprintf(tmp, sizeof tmp, "%s", path);
  for (char *p = tmp + 1; *p; p++)
    if (*p == '/') { *p = 0; mkdir(tmp, mode); *p = '/'; }
  return (mkdir(tmp, mode) != 0 && errno != EEXIST) ? -1 : 0;
}

static void rm_rf(const char *path) {
  const char *const argv[] = {"/bin/rm", "-rf", path, NULL};
  (void)run(argv);
}

int appinst_bundle_id_ok(const char *id) {
  size_t n = id ? strlen(id) : 0;
  if (n == 0 || n > 155 || id[0] == '.' || strstr(id, "..")) return 0;
  for (size_t i = 0; i < n; i++) {
    char c = id[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return 0;
  }
  return 1;
}

// ---- find Payload/<X>.app under a directory ----
static NSString *find_dot_app(NSString *root) {
  NSString *payload = [root stringByAppendingPathComponent:@"Payload"];
  NSFileManager *fm = NSFileManager.defaultManager;
  for (NSString *name in [fm contentsOfDirectoryAtPath:payload error:nil])
    if ([name.pathExtension isEqualToString:@"app"]) return [payload stringByAppendingPathComponent:name];
  return nil;
}

// ---- recursively collect regular files that are Mach-O (links are not followed: unzip.c writes none) ----
static void collect_machos(NSString *dir, NSMutableArray<NSString *> *out) {
  NSFileManager *fm = NSFileManager.defaultManager;
  NSDirectoryEnumerator *e = [fm enumeratorAtPath:dir];
  for (NSString *rel in e) {
    NSString *full = [dir stringByAppendingPathComponent:rel];
    struct stat st;
    if (lstat(full.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) continue;
    if (macho_is_macho(full.fileSystemRepresentation)) [out addObject:full];
  }
}

static NSString *hex_of(const uint8_t *b, int n) {
  NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
  for (int i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
  return s;
}

// ---- write the trust inbox JSON (the shape runtime/xnuhost/src/trustinbox_parse.rs reads) ----
static int write_trust_inbox(NSString *bundle_id, NSArray<NSString *> *cdhashes_hex) {
  mkdirs(APPINST_TRUST_INBOX, 0755);
  NSDictionary *doc = @{ @"cdhashes": cdhashes_hex, @"category": @0, @"bundle_id": bundle_id };
  NSError *err = nil;
  NSData *json = [NSJSONSerialization dataWithJSONObject:doc options:NSJSONWritingPrettyPrinted error:&err];
  if (!json) { logln("trust inbox json: %s", err.localizedDescription.UTF8String); return -1; }
  NSString *path = [NSString stringWithFormat:@"%s/%@.json", APPINST_TRUST_INBOX, bundle_id];
  if (![json writeToFile:path atomically:YES]) { logln("cannot write %s", path.UTF8String); return -1; }
  return 0;
}

static NSString *installed_path(NSString *bundle_id) {
  return [NSString stringWithFormat:@"%s/%@.plist", APPINST_INSTALLED, bundle_id];
}

// ======================================================================================================
// Phase 1: install
// ======================================================================================================
int appinst_install(const char *ipa_path) {
  @autoreleasepool {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm fileExistsAtPath:@(ipa_path)]) { logln("no such file: %s", ipa_path); return 1; }

    mkdirs(APPINST_WORK, 0755);
    char work_c[PATH_MAX];
    snprintf(work_c, sizeof work_c, "%s/%d", APPINST_WORK, (int)getpid());
    rm_rf(work_c);
    NSString *work = @(work_c);

    char err[256];
    logln("unzipping %s", ipa_path);
    if (unzip_extract(ipa_path, work_c, err, sizeof err) != 0) { logln("unzip: %s", err); rm_rf(work_c); return 1; }

    NSString *app = find_dot_app(work);
    if (!app) { logln("no Payload/*.app in the .ipa"); rm_rf(work_c); return 1; }

    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[app stringByAppendingPathComponent:@"Info.plist"]];
    NSString *bundle_id = info[@"CFBundleIdentifier"];
    NSString *exe = info[@"CFBundleExecutable"];
    if (![bundle_id isKindOfClass:NSString.class] || ![exe isKindOfClass:NSString.class]) {
      logln("Info.plist has no CFBundleIdentifier/CFBundleExecutable"); rm_rf(work_c); return 1;
    }
    if (!appinst_bundle_id_ok(bundle_id.UTF8String) || [exe containsString:@"/"]) {
      logln("refused: bundle identifier or executable name not a plain name (%s)", bundle_id.UTF8String);
      rm_rf(work_c); return 1;
    }
    logln("app %s (%s)", bundle_id.UTF8String, [info[@"CFBundleName"] ?: exe description].UTF8String);

    NSMutableArray<NSString *> *machos = [NSMutableArray array];
    collect_machos(app, machos);
    NSString *main_exe = [app stringByAppendingPathComponent:exe];
    if (![machos containsObject:main_exe]) { logln("the main executable %s is not a Mach-O", exe.UTF8String); rm_rf(work_c); return 1; }

    NSMutableArray<NSString *> *cdhashes = [NSMutableArray array];
    for (NSString *m in machos) {
      const char *mc = m.fileSystemRepresentation;

      // 1) thin to arm64e (fallback arm64); refuse an encrypted slice.
      const char *arch = NULL;
      macho_err te = macho_thin(mc, &arch);
      if (te == MACHO_ENCRYPTED) {
        logln("REFUSED: %s is still encrypted (cryptid=1). This .ipa is not decrypted; appinst does not strip DRM.",
              m.lastPathComponent.UTF8String);
        rm_rf(work_c); return 2;
      }
      if (te == MACHO_NOT_MACHO) continue;
      if (te != MACHO_OK) { logln("thin %s: %s", m.lastPathComponent.UTF8String, macho_strerror(te)); rm_rf(work_c); return 1; }

      BOOL is_main = [m isEqualToString:main_exe];

      // 2) the app's own entitlements stay on the main executable.
      char *ent = NULL; size_t ent_len = 0;
      if (is_main && macho_entitlements_xml(mc, &ent, &ent_len) != MACHO_OK) { free(ent); ent = NULL; ent_len = 0; }

      // 3) re-sign ad hoc at 4 KiB, in process (adsign.c: codesign's bytes).
      uint8_t cd[ADSIGN_CDHASH_LEN];
      const char *ident = is_main ? bundle_id.UTF8String : m.lastPathComponent.stringByDeletingPathExtension.UTF8String;
      int sr = adsign_file(mc, ident, (const uint8_t *)ent, ent_len, cd, err, sizeof err);
      free(ent);
      if (sr != 0) { logln("sign %s: %s", m.lastPathComponent.UTF8String, err); rm_rf(work_c); return 1; }

      // 4) the CDHash read back from the file must be the one signed.
      uint8_t back[MACHO_CDHASH_LEN];
      if (macho_cdhash(mc, back) != MACHO_OK || memcmp(back, cd, sizeof back) != 0) {
        logln("sign %s: the signature read back is not the one written", m.lastPathComponent.UTF8String);
        rm_rf(work_c); return 1;
      }
      [cdhashes addObject:hex_of(cd, ADSIGN_CDHASH_LEN)];
      logln("signed %-28s %s %s", m.lastPathComponent.UTF8String, arch, [cdhashes.lastObject UTF8String]);
    }

    // 5) trust inbox (xnuhost adds these to the owner trust module at the next boot).
    if (write_trust_inbox(bundle_id, cdhashes) != 0) { rm_rf(work_c); return 1; }

    // 6) place the bundle under a fresh container UUID. An app installed before keeps its data container; its old
    //    bundle goes once the new one is registered (finalize).
    NSDictionary *before = [NSDictionary dictionaryWithContentsOfFile:installed_path(bundle_id)];
    NSString *bundle_uuid = NSUUID.UUID.UUIDString;
    NSString *dest_dir = [@(APPINST_BUNDLE_ROOT) stringByAppendingPathComponent:bundle_uuid];
    mkdirs(dest_dir.fileSystemRepresentation, 0755);
    NSString *dest_app = [dest_dir stringByAppendingPathComponent:app.lastPathComponent];
    NSError *mv = nil;
    if (![fm moveItemAtPath:app toPath:dest_app error:&mv]) {
      logln("place bundle: %s", mv.localizedDescription.UTF8String);
      rm_rf(dest_dir.fileSystemRepresentation); rm_rf(work_c); return 1;
    }
    NSString *data_dir = before[@"data_path"] ?:
        [@(APPINST_DATA_ROOT) stringByAppendingPathComponent:NSUUID.UUID.UUIDString];

    // 7) pending marker for phase 2.
    mkdirs(APPINST_PENDING, 0755);
    NSMutableDictionary *marker = [@{ @"bundle_id": bundle_id, @"app_path": dest_app, @"data_path": data_dir,
                                      @"cdhashes": cdhashes } mutableCopy];
    if ([before[@"app_path"] isKindOfClass:NSString.class] && ![before[@"app_path"] isEqualToString:dest_app])
      marker[@"replaces"] = before[@"app_path"];
    NSString *marker_path = [NSString stringWithFormat:@"%s/%@.plist", APPINST_PENDING, bundle_id];
    // A second install before the restart: the first one's bundle is not wanted any more.
    NSDictionary *earlier = [NSDictionary dictionaryWithContentsOfFile:marker_path];
    if ([earlier[@"app_path"] isKindOfClass:NSString.class] && ![earlier[@"app_path"] isEqualToString:dest_app])
      rm_rf([earlier[@"app_path"] stringByDeletingLastPathComponent].fileSystemRepresentation);
    if (![marker writeToFile:marker_path atomically:YES]) { logln("cannot write %s", marker_path.UTF8String); rm_rf(work_c); return 1; }

    rm_rf(work_c);
    logln("staged %s: %lu Mach-O(s) signed. Restart iOS (back to One UI, then start it again) to finish.",
          bundle_id.UTF8String, (unsigned long)cdhashes.count);
    if (appinst_request_restart() != 0) logln("could not write the restart flag");
    return 0;
  }
}

// ======================================================================================================
// Phase 2: finalize (each boot, after xnuhost added the new CDHashes)
// ======================================================================================================
int appinst_finalize(void) {
  @autoreleasepool {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *pend = [fm contentsOfDirectoryAtPath:@(APPINST_PENDING) error:nil];
    int failures = 0;
    for (NSString *name in pend) {
      if (![name.pathExtension isEqualToString:@"plist"]) continue;
      NSString *mp = [@(APPINST_PENDING) stringByAppendingPathComponent:name];
      NSDictionary *m = [NSDictionary dictionaryWithContentsOfFile:mp];
      NSString *app_path = m[@"app_path"], *bundle_id = m[@"bundle_id"], *wanted = m[@"data_path"];
      if (![app_path isKindOfClass:NSString.class] || ![bundle_id isKindOfClass:NSString.class] ||
          !appinst_bundle_id_ok(bundle_id.UTF8String) || ![app_path hasPrefix:@APPINST_BUNDLE_ROOT "/"] ||
          ![fm fileExistsAtPath:app_path]) {
        logln("%s: not a pending install any more: removed", name.UTF8String);
        [fm removeItemAtPath:mp error:nil];
        continue;
      }
      char err[256] = {0}, data_path[PATH_MAX] = {0};
      logln("registering %s", bundle_id.UTF8String);
      if (appinst_data_container(bundle_id.UTF8String, [wanted isKindOfClass:NSString.class] ? wanted.UTF8String : NULL,
                                 data_path, sizeof data_path, err, sizeof err) != 0 ||
          appinst_register_bundle(app_path.fileSystemRepresentation, bundle_id.UTF8String, data_path, err, sizeof err) != 0) {
        failures++;
        logln("register %s failed: %s (left pending; tried again at the next boot)", bundle_id.UTF8String, err);
        continue;
      }
      NSString *old = m[@"replaces"];
      if ([old isKindOfClass:NSString.class] && [old hasPrefix:@APPINST_BUNDLE_ROOT "/"] && ![old isEqualToString:app_path])
        rm_rf(old.stringByDeletingLastPathComponent.fileSystemRepresentation);
      mkdirs(APPINST_INSTALLED, 0755);
      [@{ @"bundle_id": bundle_id, @"app_path": app_path, @"data_path": @(data_path) } writeToFile:installed_path(bundle_id)
                                                                                         atomically:YES];
      [fm removeItemAtPath:mp error:nil];
      logln("installed %s (data %s)", bundle_id.UTF8String, data_path);
    }
    if (failures == 0) unlink(APPINST_ROOT "/restart-requested");
    return failures ? 1 : 0;
  }
}

static int usage(void) {
  fprintf(stderr,
    "usage: appinst install FILE.ipa    stage a decrypted .ipa (phase 1); restart iOS to finish\n"
    "       appinst finalize            register staged apps after the restart (phase 2; run at boot)\n"
    "       appinst serve [PORT]        localhost install page (default %d)\n", APPINST_HTTP_PORT);
  return 2;
}

int main(int argc, char **argv) {
  if (argc < 2) return usage();
  if (!strcmp(argv[1], "install") && argc == 3) return appinst_install(argv[2]);
  if (!strcmp(argv[1], "finalize") && argc == 2) return appinst_finalize();
  if (!strcmp(argv[1], "serve") && argc <= 3) {
    int port = argc == 3 ? atoi(argv[2]) : APPINST_HTTP_PORT;
    if (port <= 0 || port > 65535) return usage();
    return appinst_serve(port);
  }
  return usage();
}
