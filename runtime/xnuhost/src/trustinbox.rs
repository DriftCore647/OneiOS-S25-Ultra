// SPDX-License-Identifier: MIT
//! The trust inbox at boot: the CDHashes of apps that appinst (the on-device `.ipa` installer, docs/appinst.md, ported
//! from YumikoHayamato/OneiOS PR #1) re-signed ad-hoc in the guest. The guest cannot load a trust cache itself (TXM
//! takes only signed ones, and no legacy loader exists), but the owner trust module is ours: xnuhost gives it to the
//! kernel at each boot (session/board.rs). So appinst writes one JSON per app into `/private/var/oneios/trust-inbox/`
//! (the Data volume's `/oneios/trust-inbox`) and asks for a restart; at that boot this copies the folder out of
//! `data.img` with the runtime's own APFS reader (`bin/oneios-tool image apfs-copy --newest`, no mount; the guest is
//! not running yet, so nothing writes the volume) and adds every listed CDHash to the owner module.
//!
//! Never fatal: no tool, no data image, no folder (no app installed yet) or a refused file is a log line and the boot
//! goes on with the CDHashes it has. One line at each boot where the folder exists:
//!   `appinst: trust inbox: N CDHashes from M apps (K files refused) in T ms`

use crate::trustinbox_parse;
use xh_core::{loge, logi};

/// The folder in the Data volume (whose root is iOS's /private/var).
const INBOX: &str = "/oneios/trust-inbox";
/// The most CDHashes all apps together may add (a module entry is 24 bytes: 64K is 1.5 MiB of trust cache).
const MAX_TOTAL: usize = 65536;

/// The inbox's CDHashes, or none. `runtime`, `data`, `session`: the session's folders (config.rs).
pub fn gather(runtime: &str, data: &str, session: &str) -> Vec<[u8; 20]> {
    let tool = format!("{runtime}/bin/oneios-tool");
    let image = format!("{data}/data.img");
    if session.is_empty() || !std::path::Path::new(&tool).is_file() || !std::path::Path::new(&image).is_file() {
        return Vec::new();
    }
    let started = std::time::Instant::now();
    let dst = format!("{session}/trust-inbox");
    let _ = std::fs::remove_dir_all(&dst); // apfs-copy refuses a destination that exists
    let status = std::process::Command::new(&tool)
        .args(["image", "apfs-copy", &image, INBOX, &dst, "--newest"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let Ok(entries) = std::fs::read_dir(&dst) else {
        // No folder copied: no app was ever installed (the usual case), or the tool failed (its status says which).
        if let Ok(s) = status {
            if !s.success() && s.code() != Some(1) {
                logi!("appinst: trust inbox not read ({tool} exit {:?}): no app CDHashes added", s.code());
            }
        }
        return Vec::new();
    };
    let (mut out, mut apps, mut refused) = (Vec::new(), 0usize, 0usize);
    let mut names: Vec<_> =
        entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    names.sort();
    for path in names {
        let text = std::fs::read(&path).ok().filter(|b| b.len() <= 1 << 20).and_then(|b| String::from_utf8(b).ok());
        match text.as_deref().map(trustinbox_parse::cdhashes) {
            Some(Ok(hashes)) if out.len() + hashes.len() <= MAX_TOTAL => {
                out.extend(hashes);
                apps += 1;
            }
            Some(Ok(_)) => {
                loge!("appinst: trust inbox: {}: over the {MAX_TOTAL} CDHashes of all apps: refused", path.display());
                refused += 1;
            }
            Some(Err(why)) => {
                loge!("appinst: trust inbox: {}: {why}: refused", path.display());
                refused += 1;
            }
            None => {
                loge!("appinst: trust inbox: {}: not readable text: refused", path.display());
                refused += 1;
            }
        }
    }
    logi!(
        "appinst: trust inbox: {} CDHashes from {apps} apps ({refused} files refused) in {} ms",
        out.len(),
        started.elapsed().as_millis()
    );
    out
}
