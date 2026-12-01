// SPDX-License-Identifier: MIT
//! The trust inbox's files (appinst, the on-device `.ipa` installer ported from YumikoHayamato/OneiOS PR #1,
//! docs/appinst.md): one JSON per installed app, `{"cdhashes":["<40 hex>", ...], "category":0}`, written by the guest
//! into `/private/var/oneios/trust-inbox/`. xnuhost adds these CDHashes to the owner trust module it gives the kernel
//! at boot (trustinbox.rs, session/board.rs), so the app's ad-hoc re-signed binaries run. Pure: no I/O, so the format is
//! tested on any host: `rustc --edition=2021 --test runtime/xnuhost/src/trustinbox_parse.rs`.

/// The most CDHashes one file may give (an app with that many Mach-O files is not an app); more is refused whole.
pub const MAX_PER_FILE: usize = 4096;

/// The CDHashes of one inbox file. Err: why the file is refused (then none of its hashes is taken).
pub fn cdhashes(text: &str) -> Result<Vec<[u8; 20]>, &'static str> {
    let key = text.find("\"cdhashes\"").ok_or("no \"cdhashes\" key")?;
    let rest = &text[key + "\"cdhashes\"".len()..];
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':').ok_or("\"cdhashes\" is not followed by ':'")?.trim_start();
    let rest = rest.strip_prefix('[').ok_or("\"cdhashes\" is not a list")?;
    let end = rest.find(']').ok_or("the \"cdhashes\" list is not closed")?;
    let list = &rest[..end];
    let mut out = Vec::new();
    for item in list.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let hex = item.strip_prefix('"').and_then(|s| s.strip_suffix('"')).ok_or("a CDHash is not a string")?;
        out.push(hash(hex).ok_or("a CDHash is not 40 hex digits")?);
        if out.len() > MAX_PER_FILE {
            return Err("more CDHashes than an app can have");
        }
    }
    Ok(out)
}

fn hash(hex: &str) -> Option<[u8; 20]> {
    let b = hex.as_bytes();
    if b.len() != 40 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 20];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789abcdef0123456789abcdef01234567";
    const B: &str = "FEDCBA9876543210FEDCBA9876543210FEDCBA98";

    #[test]
    fn the_inbox_shape() {
        let text = format!("{{\"cdhashes\":[\"{A}\", \"{B}\"],\"category\":0}}");
        let got = cdhashes(&text).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0][0], 0x01);
        assert_eq!(got[0][19], 0x67);
        assert_eq!(got[1][0], 0xfe);
        // spaces and new lines as a pretty printer writes them, the key not first
        let text = format!("{{\n  \"category\" : 0,\n  \"cdhashes\" : [\n    \"{A}\"\n  ]\n}}\n");
        assert_eq!(cdhashes(&text).unwrap().len(), 1);
        assert_eq!(cdhashes("{\"cdhashes\":[]}").unwrap().len(), 0);
    }

    #[test]
    fn refused_whole() {
        assert!(cdhashes("{}").is_err());
        assert!(cdhashes("{\"cdhashes\":\"x\"}").is_err());
        assert!(cdhashes("{\"cdhashes\":[\"0123\"]}").is_err()); // too short
        assert!(cdhashes(&format!("{{\"cdhashes\":[\"{A}\", 5]}}")).is_err()); // not a string
        let bad = format!("{}zz", &A[..38]);
        assert!(cdhashes(&format!("{{\"cdhashes\":[\"{bad}\"]}}")).is_err()); // not hex
        assert!(cdhashes(&format!("{{\"cdhashes\":[\"{A}\"")).is_err()); // not closed
        let many = vec![format!("\"{A}\""); MAX_PER_FILE + 1].join(",");
        assert!(cdhashes(&format!("{{\"cdhashes\":[{many}]}}")).is_err());
    }
}
