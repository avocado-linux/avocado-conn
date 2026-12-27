//! The device's Avocado target from os-release (`AVOCADO_TARGET=<target>`),
//! reported in the shadow. It changes only with an OS update, which restarts
//! conn, so it is read once.

use std::path::Path;

/// The OS file. `/etc/os-release` is a symlink to it, but a merged
/// configuration extension can replace `/etc/os-release` with its own file.
/// systemd-sysext refuses an extension that contains `/usr/lib/os-release`,
/// so only this file is read.
const PATH: &str = "/usr/lib/os-release";

/// The Avocado target of this device, or `None` on images without
/// `AVOCADO_TARGET` (older images).
#[cfg(not(test))]
pub fn target() -> Option<&'static str> {
    static TARGET: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    TARGET
        .get_or_init(|| read_target(Path::new(PATH)))
        .as_deref()
}

/// The target that [`target()`] gives in tests, so that tests can check
/// that each shadow has it.
#[cfg(test)]
pub const TEST_TARGET: &str = "test-target";

#[cfg(test)]
pub fn target() -> Option<&'static str> {
    Some(TEST_TARGET)
}

/// `AVOCADO_TARGET` from the os-release file at `path`, or `None` when the
/// file cannot be read or has no value.
fn read_target(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    value(&text, "AVOCADO_TARGET")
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

/// Add `"target"` to a shadow when there is a target.
/// `crate::shadow::build_shadow` calls it with [`target()`].
pub fn add_target(shadow: &mut serde_json::Value, target: Option<&str>) {
    if let Some(t) = target {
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
    fn the_os_file_is_the_one_extensions_cannot_replace() {
        // systemd-confext merges over /etc, so /etc/os-release can come from
        // an extension. systemd-sysext refuses an extension that ships
        // /usr/lib/os-release, so this file is always the OS file.
        assert_eq!(PATH, "/usr/lib/os-release");
    }

    #[test]
    fn reads_the_target_from_a_file() {
        let dir = std::env::temp_dir().join(format!("conn-os-release-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("os-release");
        std::fs::write(&path, "ID=avocado\nAVOCADO_TARGET=raspberrypi5\n").unwrap();
        assert_eq!(read_target(&path).as_deref(), Some("raspberrypi5"));
        std::fs::write(&path, "ID=avocado\n").unwrap();
        assert_eq!(read_target(&path), None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(read_target(&path), None);
    }

    #[test]
    fn add_target_sets_the_target_key() {
        let mut shadow = serde_json::json!({"type": "shadow"});
        add_target(&mut shadow, Some("qemux86-64"));
        assert_eq!(
            shadow,
            serde_json::json!({"type": "shadow", "target": "qemux86-64"})
        );
    }

    #[test]
    fn add_target_without_a_target_leaves_the_shadow_as_it_is() {
        let mut shadow = serde_json::json!({"type": "shadow"});
        add_target(&mut shadow, None);
        assert_eq!(shadow, serde_json::json!({"type": "shadow"}));
    }

    #[test]
    fn the_last_line_wins() {
        let text = "AVOCADO_TARGET=a\nAVOCADO_TARGET=b\n";
        assert_eq!(value(text, "AVOCADO_TARGET").as_deref(), Some("b"));
    }
}
