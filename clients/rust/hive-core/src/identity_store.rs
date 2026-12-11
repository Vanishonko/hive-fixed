//! Where the device identity lives.
//!
//! A Hive identity is a pair of P-256 keys (one for signing, one for receiving
//! wrapped server keys). It has to survive restarts, and every tool on the machine
//! that claims to be "this device" has to be the *same* device — otherwise a server
//! you create with one cannot be read by the other, because server keys are wrapped
//! to the ECDH key it was created with.
//!
//! So the CLI and the GUI share one file. File format is two base64url lines:
//!
//! ```text
//! <signing scalar>
//! <ecdh scalar>
//! ```
//!
//! A single-line file is an older identity: its signing half is kept (so the uid
//! other people have seen does not change) and an ECDH half is minted.

use std::path::{Path, PathBuf};

use crate::crypto::unb64u;
use crate::identity::Identity;

/// `%APPDATA%\hive-rust\identity` on Windows, `~/.config/hive-rust/identity` elsewhere.
pub fn default_path() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("XDG_CONFIG_HOME").map(PathBuf::from))
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|_| std::env::temp_dir());

    // `identity.b64` is the name the GUI has used all along; keeping it means an
    // existing device keeps the uid other people have already seen.
    base.join("hive-rust").join("identity.b64")
}

/// Load the identity at `path`, creating and saving one if there is none.
pub fn load_or_create(path: &Path) -> Identity {
    if let Ok(text) = std::fs::read_to_string(path) {
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();

        match lines.as_slice() {
            [sign, ecdh] => {
                if let (Ok(s), Ok(e)) = (unb64u(sign), unb64u(ecdh)) {
                    if let Ok(id) = Identity::from_parts(&s, &e) {
                        return id;
                    }
                }
            }
            [sign] => {
                // Pre-ECDH file: keep the uid, add the half that receives wraps.
                if let Ok(id) = Identity::from_b64(sign) {
                    let _ = save(path, &id);
                    return id;
                }
            }
            _ => {}
        }
    }

    let id = Identity::generate();
    let _ = save(path, &id);
    id
}

/// Write an identity to `path`, creating parent directories.
///
/// Returns the error instead of swallowing it: a device identity that silently fails
/// to save looks exactly like "the app forgot my account" on the next launch.
pub fn save(path: &Path, id: &Identity) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(
        path,
        format!("{}\n{}\n", id.private_b64(), id.ecdh_private_b64()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_a_file() {
        // Writes go under `target/`, not the system temp dir: this workspace runs
        // with file access confined to the repository, and a silent EPERM here used
        // to look like an unstable identity.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("identity-{}", std::process::id()));
        let path = dir.join("identity");
        let _ = std::fs::remove_file(&path);

        // Save and load are tested separately so a failed write is not reported as
        // an unstable identity.
        let first = Identity::generate();
        save(&path, &first).expect("writing the identity must not fail");

        let text = std::fs::read_to_string(&path).expect("the file must exist");
        assert_eq!(
            text.lines().filter(|l| !l.trim().is_empty()).count(),
            2,
            "two scalars expected, got: {text:?}"
        );

        let second = load_or_create(&path);
        assert_eq!(first.uid(), second.uid(), "uid must be stable across loads");
        assert_eq!(
            first.ecdh_public_bytes(),
            second.ecdh_public_bytes(),
            "the ECDH key must be stable, or every wrap for this device is lost"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
