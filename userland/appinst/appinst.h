// SPDX-License-Identifier: MIT
// appinst: on-device .ipa installer for the OneiOS guest. Shared paths and the two-phase contract.
// Ported from YumikoHayamato/OneiOS PR #1 (branch appinst-ipa-installer, fa33d07, 2026-11-25); README.md says what
// this tree changed.
//
// Why two phases: the only thing that makes a code signature valid here is the CDHash being in a trust cache, and
// the guest's owner trust module is given by xnuhost at boot (docs/booter.md, the trust inbox). So a freshly
// re-signed app is NOT trusted until the next guest boot.
//
//   Phase 1  `appinst install FILE.ipa`: unzip, thin to arm64e (else arm64), refuse an encrypted slice, re-sign every
//            Mach-O ad hoc at 4 KiB (adsign.c, in process: no ldid), write their CDHashes to the trust inbox, place
//            the .app under a new container UUID, write a pending marker, ask for a restart.
//   (restart) xnuhost copies the trust inbox out of data.img and adds the CDHashes to the owner trust module.
//   Phase 2  `appinst finalize` (each boot, from oneios-init): make the data container, register each pending app
//            with LaunchServices, record it as installed.
#ifndef ONEIOS_APPINST_H
#define ONEIOS_APPINST_H

#define APPINST_ROOT        "/private/var/oneios/appinst"
#define APPINST_WORK        APPINST_ROOT "/work"          // temp unzip/sign scratch
#define APPINST_PENDING     APPINST_ROOT "/pending"       // <bundleid>.plist markers for phase 2
#define APPINST_INSTALLED   APPINST_ROOT "/installed"     // <bundleid>.plist: where an installed app and its data are

// Where the boot addon puts appinst and oneios-init (oneios-tool ios addon --oneios, hosted 0117): written into the
// Data store at every boot, their CDHashes trusted with the add-on's.
#define APPINST_BIN         "/private/var/ngpu/oneios/bin"

// The trust inbox: one JSON per app, {"cdhashes":["<40 hex>",...],"category":0}. xnuhost reads it out of data.img at
// each boot (runtime/xnuhost/src/trustinbox.rs: the Data volume's /oneios/trust-inbox).
#define APPINST_TRUST_INBOX "/private/var/oneios/trust-inbox"

// Where third-party apps and their data live, as on stock iOS.
#define APPINST_BUNDLE_ROOT "/private/var/containers/Bundle/Application"
#define APPINST_DATA_ROOT   "/private/var/mobile/Containers/Data/Application"

#define APPINST_HTTP_PORT   8088   // localhost only

// subcommands
int appinst_install(const char *ipa_path);   // phase 1
int appinst_finalize(void);                   // phase 2 (idempotent; safe to run every boot)
int appinst_serve(int port);                  // localhost install page (serve.m)

// The app's data container (made with MobileContainerManager, else by hand with its metadata), then the bundle
// registered with LaunchServices in place. register.m. 0 on success; `data_path` gets the container's path.
int appinst_data_container(const char *bundle_id, const char *wanted_path, char *data_path, int size, char *err, int errsz);
int appinst_register_bundle(const char *app_path, const char *bundle_id, const char *data_path, char *err, int errsz);

// Ask for the guest restart that commits a staged install (vm.c). Writes a flag; the restart is the owner's.
int appinst_request_restart(void);

// A bundle identifier appinst takes: 1-155 of [A-Za-z0-9.-], not starting with '.', no "..": it names files.
int appinst_bundle_id_ok(const char *id);

#endif
