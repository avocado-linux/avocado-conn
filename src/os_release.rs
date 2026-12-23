//! The device's Avocado target from os-release (`AVOCADO_TARGET=<target>`),
//! reported in the shadow. It changes only with an OS update, which restarts
//! conn, so it is read once.

use std::path::Path;
use std::sync::OnceLock;

/// os-release(5): `/etc/os-release` wins; `/usr/lib/os-release` is the
/// fallback when it does not exist.
const PATHS: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];

static TARGET: OnceLock<Option<String>> = OnceLock::new();

/// The Avocado target of this device, or `None` on images without
/// `AVOCADO_TARGET` (older images).
pub fn target() -> Option<&'static str> {
    TARGET
        .get_or_init(|| {
            let path = PATHS.iter().map(Path::new).find(|p| p.exists())?;
            let text = std::fs::read_to_string(path).ok()?;
            value(&text, "AVOCADO_TARGET")
        })
        .as_deref()
}

/// The value of `key` in os-release text: `KEY=value`, with optional single
/// or double quotes. A later line wins. Empty values give `None`.
fn value(text: &str, key: &str) -> Option<String> {
    let raw = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim())
        .next_back()?;
    let unquoted = match raw.as_bytes() {
        [q @ (b'"' | b'\''), .., end] if end == q => &raw[1..raw.len() - 1],
        _ => raw,
    };
    // Double-quoted values can escape `\ " $ \``; drop the backslash.
    let mut out = String::with_capacity(unquoted.len());
    let mut chars = unquoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            c if c.is_control() => return None,
            c => out.push(c),
        }
    }
    let out = out.trim().to_string();
    (!out.is_empty()).then_some(out)
}

/// Add `"target"` to a shadow when the image reports one.
pub fn add_target(shadow: &mut serde_json::Value) {
    if let Some(t) = target() {
        shadow["target"] = serde_json::json!(t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_target_with_and_without_quotes() {
        let text = "NAME=\"Avocado OS\"\nID=avocado\nAVOCADO_TARGET=raspberrypi4\n";
        assert_eq!(
            value(text, "AVOCADO_TARGET").as_deref(),
            Some("raspberrypi4")
        );
        for line in [
            "AVOCADO_TARGET=\"qemux86-64\"",
            "AVOCADO_TARGET='qemux86-64'",
            "  AVOCADO_TARGET = qemux86-64  ",
        ] {
            assert_eq!(
                value(line, "AVOCADO_TARGET").as_deref(),
                Some("qemux86-64"),
                "{line}"
            );
        }
    }

    #[test]
    fn a_missing_or_empty_target_is_none() {
        let text = "NAME=\"Avocado OS\"\nID=avocado\n";
        assert_eq!(value(text, "AVOCADO_TARGET"), None);
        assert_eq!(value("AVOCADO_TARGET=", "AVOCADO_TARGET"), None);
        assert_eq!(value("AVOCADO_TARGET=\"\"", "AVOCADO_TARGET"), None);
        assert_eq!(value("#AVOCADO_TARGET=x", "AVOCADO_TARGET"), None);
        // Other keys that end the same way do not match.
        assert_eq!(value("MY_AVOCADO_TARGET=x", "AVOCADO_TARGET"), None);
    }

    #[test]
    fn the_last_line_wins() {
        let text = "AVOCADO_TARGET=a\nAVOCADO_TARGET=b\n";
        assert_eq!(value(text, "AVOCADO_TARGET").as_deref(), Some("b"));
    }
}
