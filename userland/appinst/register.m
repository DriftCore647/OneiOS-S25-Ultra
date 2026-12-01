// SPDX-License-Identifier: MIT
// register.m — phase 2: the app's data container, then its bundle registered with LaunchServices in place, so it
// appears on the Home Screen. Called by `appinst finalize` after the restart made the bundle's CDHashes trusted.
// Ported from YumikoHayamato/OneiOS PR #1 (fa33d07); this tree adds the data container (MobileContainerManager, else
// a folder with its metadata), loads the private frameworks before asking for their classes, and gives LaunchServices
// the container and the app's environment, as TrollStore's registration does.
//
// Private classes are reached through the Objective-C runtime (NSClassFromString after dlopen), so nothing links
// against a private framework. None of this has run in a guest yet (README.md "Status").
#import <Foundation/Foundation.h>

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "appinst.h"

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)registerApplicationDictionary:(NSDictionary *)dict;
- (BOOL)registerApplication:(NSURL *)url;
@end

@interface MCMContainer : NSObject
+ (instancetype)containerWithIdentifier:(NSString *)identifier createIfNecessary:(BOOL)create existed:(BOOL *)existed
                                  error:(NSError **)error;
@property (readonly) NSURL *url;
@end

static void load(const char *path) {
  if (!dlopen(path, RTLD_NOW | RTLD_GLOBAL)) fprintf(stderr, "appinst: dlopen %s: %s\n", path, dlerror());
}

static LSApplicationWorkspace *workspace(void) {
  load("/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices");
  Class cls = NSClassFromString(@"LSApplicationWorkspace");
  return cls ? [cls defaultWorkspace] : nil;
}

static int mkdirs(const char *path, mode_t mode) {
  char tmp[1024];
  snprintf(tmp, sizeof tmp, "%s", path);
  for (char *p = tmp + 1; *p; p++)
    if (*p == '/') { *p = 0; mkdir(tmp, mode); *p = '/'; }
  return (mkdir(tmp, mode) != 0 && errno != EEXIST) ? -1 : 0;
}

int appinst_data_container(const char *bundle_id_c, const char *wanted, char *data_path, int size, char *err, int errsz) {
  @autoreleasepool {
    NSString *bundle_id = @(bundle_id_c);
    // 1) containermanagerd makes (or finds) it: it then knows the container, as for an App Store app.
    load("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager");
    Class cls = NSClassFromString(@"MCMAppDataContainer");
    if (cls) {
      NSError *e = nil;
      BOOL existed = NO;
      MCMContainer *c = nil;
      @try {
        c = [cls containerWithIdentifier:bundle_id createIfNecessary:YES existed:&existed error:&e];
      } @catch (NSException *x) {
        fprintf(stderr, "appinst: MCMAppDataContainer threw: %s\n", x.reason.UTF8String);
      }
      if (c.url.path.length) {
        snprintf(data_path, size, "%s", c.url.path.fileSystemRepresentation);
        fprintf(stderr, "appinst: data container %s (%s, containermanagerd)\n", data_path, existed ? "kept" : "new");
        return 0;
      }
      fprintf(stderr, "appinst: MCMAppDataContainer gave none (%s): the folder by hand\n",
              e.localizedDescription.UTF8String ?: "no error");
    }
    // 2) by hand: the folder appinst chose (or kept), its subfolders, its metadata, owned by mobile.
    NSString *dir = wanted ? @(wanted) : [@(APPINST_DATA_ROOT) stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    if (![dir hasPrefix:@APPINST_DATA_ROOT "/"]) { snprintf(err, errsz, "data container %s outside %s", dir.UTF8String, APPINST_DATA_ROOT); return -1; }
    for (NSString *sub in @[@"Documents", @"Library/Caches", @"Library/Preferences", @"tmp", @"SystemData"])
      if (mkdirs([dir stringByAppendingPathComponent:sub].fileSystemRepresentation, 0755) != 0) {
        snprintf(err, errsz, "cannot make %s", dir.UTF8String);
        return -1;
      }
    NSString *meta = [dir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
    if (![NSFileManager.defaultManager fileExistsAtPath:meta])
      [@{ @"MCMMetadataIdentifier": bundle_id, @"MCMMetadataContentClass": @2,
          @"MCMMetadataUUID": dir.lastPathComponent } writeToFile:meta atomically:YES];
    NSDirectoryEnumerator *walk = [NSFileManager.defaultManager enumeratorAtPath:dir];
    lchown(dir.fileSystemRepresentation, 501, 501);
    for (NSString *rel in walk) lchown([dir stringByAppendingPathComponent:rel].fileSystemRepresentation, 501, 501);
    snprintf(data_path, size, "%s", dir.fileSystemRepresentation);
    fprintf(stderr, "appinst: data container %s (by hand)\n", data_path);
    return 0;
  }
}

// The registration dictionary LaunchServices takes for a user app at `app_path` with its data at `data_path`.
static NSDictionary *registration_dict(NSString *app_path, NSString *bundle_id, NSString *data_path) {
  NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[app_path stringByAppendingPathComponent:@"Info.plist"]];
  NSMutableDictionary *d = [NSMutableDictionary dictionary];
  if (info) [d addEntriesFromDictionary:info];
  d[@"ApplicationType"] = @"User";
  d[@"CFBundleIdentifier"] = bundle_id;
  d[@"CodeInfoIdentifier"] = bundle_id;
  d[@"CompatibilityState"] = @0;
  d[@"Path"] = app_path;
  d[@"Container"] = data_path;
  d[@"EnvironmentVariables"] = @{ @"CFFIXED_USER_HOME": data_path, @"HOME": data_path,
                                  @"TMPDIR": [data_path stringByAppendingPathComponent:@"tmp"] };
  d[@"IsContainerized"] = @YES;
  d[@"IsDeletable"] = @YES;
  d[@"IsAdHocSigned"] = @YES;
  d[@"HasMIDBasedSINF"] = @0;
  d[@"MissingSINF"] = @0;
  d[@"FamilyID"] = @0;
  d[@"IsOnDemandInstallCapable"] = @0;
  d[@"SignerOrganization"] = @"Apple Inc.";
  d[@"SignerIdentity"] = @"Apple iPhone OS Application Signing";
  d[@"LSInstallType"] = @1;
  d[@"MinimumOSVersion"] = info[@"MinimumOSVersion"] ?: @"27.0";
  return d;
}

int appinst_register_bundle(const char *app_path_c, const char *bundle_id_c, const char *data_path_c, char *err, int errsz) {
  @autoreleasepool {
    NSString *app_path = @(app_path_c), *bundle_id = @(bundle_id_c), *data_path = @(data_path_c);
    LSApplicationWorkspace *ws = workspace();
    if (!ws) { snprintf(err, errsz, "LSApplicationWorkspace unavailable (MobileCoreServices)"); return -1; }
    err[0] = 0;
    @try {
      if ([ws registerApplicationDictionary:registration_dict(app_path, bundle_id, data_path)]) return 0;
    } @catch (NSException *e) {
      snprintf(err, errsz, "registerApplicationDictionary threw: %s", e.reason.UTF8String);
    }
    @try {
      if ([ws registerApplication:[NSURL fileURLWithPath:app_path isDirectory:YES]]) return 0;
    } @catch (NSException *e) {
      snprintf(err, errsz, "registerApplication threw: %s", e.reason.UTF8String);
    }
    if (err[0] == 0) snprintf(err, errsz, "LaunchServices refused the registration (both calls returned NO)");
    return -1;
  }
}
