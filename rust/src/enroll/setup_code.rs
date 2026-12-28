//! The setup code: what a new box shows whoever set it up, so that the
//! first stranger to reach its address cannot make it theirs.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Where the code is kept while nobody has founded the box, beside its
/// data and readable by its owner alone.
pub const SETUP_CODE_FILE: &str = "state/setup-code";

/// No letters or digits that look like another.
const ALPHABET: &[u8; 31] = b"ABCDEFGHJKLMNPQRSTUVWXYZ2345679";
const LENGTH: usize = 8;

/// The code a box without a founder asks for.
#[derive(Debug)]
pub struct SetupCode {
    code: String,
    file: PathBuf,
}

impl SetupCode {
    /// The code in `file`, made now if there is none: a restart before
    /// the box is founded keeps the code that was already read out.
    pub fn at(file: &Path) -> std::io::Result<Self> {
        let code = match std::fs::read_to_string(file).map(|kept| plain(&kept)) {
            Ok(kept) if kept.len() == LENGTH => {
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
                kept
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {
                let code = new_code()?;
                let _ = std::fs::remove_file(file);
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(file)?
                    .write_all(format!("{}\n", shown(&code)).as_bytes())?;
                code
            }
        };
        Ok(SetupCode { code, file: file.to_path_buf() })
    }

    /// Whether `typed` is the code, however it was spaced or cased.
    pub fn is(&self, typed: &str) -> bool {
        let typed = plain(typed);
        typed.len() == self.code.len()
            && typed.bytes().zip(self.code.bytes()).fold(0, |differs, (a, b)| differs | (a ^ b)) == 0
    }

    /// The box has its founder; the code is of no more use.
    pub fn used(&self) {
        remove(&self.file);
    }

    /// The code as a person reads it out: `ABCD-EFGH`.
    pub fn shown(&self) -> String {
        shown(&self.code)
    }
}

/// Removes a code that a box which has its founder still holds.
pub fn remove(file: &Path) {
    if let Err(e) = std::fs::remove_file(file) {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("setup: could not remove {}: {e}", file.display());
        }
    }
}

fn plain(typed: &str) -> String {
    typed.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect()
}

fn shown(code: &str) -> String {
    let (first, second) = code.split_at(LENGTH / 2);
    format!("{first}-{second}")
}

fn new_code() -> std::io::Result<String> {
    let mut code = String::new();
    while code.len() < LENGTH {
        let mut byte = [0u8; 1];
        getrandom::getrandom(&mut byte).map_err(|e| std::io::Error::other(e.to_string()))?;
        // 248 is the last multiple of 31 in a byte: no letter is likelier.
        if byte[0] < 248 {
            code.push(ALPHABET[byte[0] as usize % ALPHABET.len()] as char);
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_is_kept_private_and_until_it_is_used() {
        let dir = std::env::temp_dir().join(format!("tinyweb-setup-code-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("setup-code");
        remove(&file);
        let code = SetupCode::at(&file).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let shown = code.shown();
        assert_eq!(shown.len(), 9);
        assert_eq!(SetupCode::at(&file).unwrap().shown(), shown, "a restart keeps it");

        for typed in [shown.clone(), shown.to_lowercase(), shown.replace('-', " "), shown.replace('-', "")] {
            assert!(code.is(&typed), "{typed}");
        }
        for typed in ["", &shown[..4], "AAAA-AAAA-AAAA"] {
            assert!(!code.is(typed), "{typed}");
        }
        code.used();
        assert!(!file.exists());
        assert_ne!(SetupCode::at(&file).unwrap().shown(), shown);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
