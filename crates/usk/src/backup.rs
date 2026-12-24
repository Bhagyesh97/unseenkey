//! Backup copies of the vault, and putting one back.
//!
//! A backup is the vault file itself, copied at one consistent moment. It is
//! as encrypted as the original and opens with the password (or the recovery
//! phrase) the vault had when the copy was made. Nothing is ever exported in
//! the clear: a file of readable keys is what this tool exists to get rid of.

use crate::client::Client;
use crate::io::CliError;
use std::path::{Path, PathBuf};
use unseenkey_core::storage::sqlite::SqliteStorage;
use unseenkey_core::time::SystemClock;
use unseenkey_core::vault::Vault;
use unseenkey_daemon::VaultPaths;

fn general(e: impl std::fmt::Display) -> CliError {
    CliError::general(e.to_string())
}

/// The vault id of the vault file at `path`, which proves it is one.
fn vault_id_of(path: &Path) -> Result<String, CliError> {
    let storage = SqliteStorage::open(path).map_err(general)?;
    let v = Vault::open(storage, SystemClock)
        .map_err(|e| CliError::general(format!("{} is not a vault: {e}", path.display())))?;
    Ok(v.vault_id().to_hex())
}

/// Write a backup copy of the vault to `dest`, which must not exist yet.
/// Works while the service is running, locked or not. Returns the vault id.
pub fn backup(paths: &VaultPaths, dest: &Path) -> Result<String, CliError> {
    if !paths.vault.exists() {
        return Err(CliError::general(
            "there is no vault yet; create one with `usk init`",
        ));
    }
    if dest.is_dir() {
        return Err(CliError::general(format!(
            "{} is a folder; give the copy a file name, such as {}",
            dest.display(),
            dest.join("unseenkey-backup.db").display()
        )));
    }
    if dest.exists() {
        return Err(CliError::general(format!(
            "{} already exists; choose another name so an older copy is not lost",
            dest.display()
        )));
    }
    SqliteStorage::copy_to(&paths.vault, dest).map_err(general)?;
    // Read it back: a copy that cannot be opened is found now, not on the
    // day it is needed.
    match vault_id_of(dest) {
        Ok(id) => Ok(id),
        Err(e) => {
            let _ = std::fs::remove_file(dest);
            Err(CliError::general(format!(
                "the copy could not be read back and was removed: {}",
                e.message
            )))
        }
    }
}

/// The files SQLite keeps beside a database that is open.
fn side_files(vault: &Path) -> [PathBuf; 2] {
    let with = |suffix: &str| {
        let mut name = vault.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    };
    [with("-wal"), with("-shm")]
}

/// What a restore did.
pub struct Restored {
    /// The id of the vault now in place.
    pub vault_id: String,
    /// Where the vault that was in place before was kept, if there was one.
    pub previous: Option<PathBuf>,
}

/// Put the backup at `src` in the vault's place. The service is stopped
/// first. The vault that was there is kept beside it, never deleted. The
/// caller has already asked the person whether they mean it.
pub fn restore(paths: &VaultPaths, src: &Path) -> Result<Restored, CliError> {
    if !src.is_file() {
        return Err(CliError::general(format!(
            "{} is not a file",
            src.display()
        )));
    }
    std::fs::create_dir_all(&paths.dir).map_err(general)?;
    // Work on a copy, so the backup itself is never opened for writing.
    let incoming = paths.dir.join("vault.db.restoring");
    let _ = std::fs::remove_file(&incoming);
    SqliteStorage::copy_to(src, &incoming)
        .map_err(|e| CliError::general(format!("{} could not be read: {e}", src.display())))?;
    let cleanup = |e: CliError| {
        let _ = std::fs::remove_file(&incoming);
        for f in side_files(&incoming) {
            let _ = std::fs::remove_file(f);
        }
        e
    };
    let vault_id = vault_id_of(&incoming).map_err(cleanup)?;
    for f in side_files(&incoming) {
        let _ = std::fs::remove_file(f);
    }

    // Nothing may hold the old vault open while it is swapped.
    if let Some(c) = Client::try_connect(paths) {
        let _ = c.post("/v1/shutdown", serde_json::json!({}));
        let gone = crate::daemon::wait_until(std::time::Duration::from_secs(12), || {
            (Client::try_connect(paths).is_none() && !paths.addr.exists()).then_some(())
        });
        if gone.is_none() {
            return Err(cleanup(CliError::general(
                "the Unseenkey service did not stop; quit the app from its tray icon and try again",
            )));
        }
    }

    let previous = if paths.vault.exists() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let aside = paths.dir.join(format!("vault.db.replaced-{stamp}"));
        // A consistent copy, including what is still in the write-ahead log.
        SqliteStorage::copy_to(&paths.vault, &aside)
            .map_err(general)
            .map_err(cleanup)?;
        std::fs::remove_file(&paths.vault)
            .map_err(general)
            .map_err(cleanup)?;
        for f in side_files(&paths.vault) {
            let _ = std::fs::remove_file(f);
        }
        Some(aside)
    } else {
        None
    };
    std::fs::rename(&incoming, &paths.vault).map_err(|e| {
        CliError::general(format!(
            "the backup could not be moved into place ({e}); it is at {}{}",
            incoming.display(),
            previous
                .as_ref()
                .map(|p| format!(", and the vault from before is at {}", p.display()))
                .unwrap_or_default()
        ))
    })?;
    Ok(Restored { vault_id, previous })
}

#[cfg(test)]
mod tests {
    use super::*;
    use unseenkey_core::crypto::kdf::Argon2Profile;
    use unseenkey_core::crypto::SecretBytes;

    fn make(dir: &Path, password: &str) -> (VaultPaths, String) {
        let paths = VaultPaths::from_vault_file(&dir.join("vault.db"));
        let (v, _kit) = Vault::create(
            SqliteStorage::open(&paths.vault).unwrap(),
            SystemClock,
            &SecretBytes::from(password),
            Argon2Profile::MINIMUM,
        )
        .unwrap();
        let id = v.vault_id().to_hex();
        (paths, id)
    }

    fn opens_with(path: &Path, password: &str) -> bool {
        let mut v = Vault::open(SqliteStorage::open(path).unwrap(), SystemClock).unwrap();
        v.unlock_with_password(&SecretBytes::from(password)).is_ok()
    }

    #[test]
    fn a_backup_opens_with_the_password_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, id) = make(dir.path(), "first-password-123");
        let copy = dir.path().join("copy.db");
        assert_eq!(backup(&paths, &copy).unwrap(), id);
        assert!(opens_with(&copy, "first-password-123"));
        assert!(!opens_with(&copy, "another-password-123"));
        // A second copy under the same name is refused, and so is a folder.
        assert!(backup(&paths, &copy).is_err());
        assert!(backup(&paths, dir.path()).is_err());
    }

    #[test]
    fn a_backup_taken_while_the_vault_is_open_holds_what_was_just_written() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_vault_file(&dir.path().join("vault.db"));
        // Held open and unlocked, as the service holds it: what it wrote is
        // still in the write-ahead log, which a plain file copy would miss.
        let (mut live, _kit) = Vault::create(
            SqliteStorage::open(&paths.vault).unwrap(),
            SystemClock,
            &SecretBytes::from("first-password-123"),
            Argon2Profile::MINIMUM,
        )
        .unwrap();
        let salt = unseenkey_core::crypto::random_array::<32>();
        let wrap = live
            .add_key_wrap(
                "test",
                "added after creation",
                salt,
                &SecretBytes::random(32),
            )
            .unwrap();
        let copy = dir.path().join("copy.db");
        backup(&paths, &copy).unwrap();
        let restored = Vault::open(SqliteStorage::open(&copy).unwrap(), SystemClock).unwrap();
        assert!(restored.key_wraps().iter().any(|w| w.id == wrap));
        assert!(opens_with(&copy, "first-password-123"));
        drop(live);
    }

    #[test]
    fn a_restore_swaps_the_vault_and_keeps_the_one_from_before() {
        let old = tempfile::tempdir().unwrap();
        let (old_paths, old_id) = make(old.path(), "old-password-1234");
        let copy = old.path().join("copy.db");
        backup(&old_paths, &copy).unwrap();

        let new = tempfile::tempdir().unwrap();
        let (new_paths, new_id) = make(new.path(), "new-password-1234");
        assert_ne!(old_id, new_id);
        let done = restore(&new_paths, &copy).unwrap();
        assert_eq!(done.vault_id, old_id);
        assert!(opens_with(&new_paths.vault, "old-password-1234"));
        let previous = done.previous.expect("the vault from before is kept");
        assert!(opens_with(&previous, "new-password-1234"));
        // The backup itself is untouched and still opens.
        assert!(opens_with(&copy, "old-password-1234"));
        assert!(!new.path().join("vault.db.restoring").exists());
    }

    #[test]
    fn a_file_that_is_not_a_vault_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, id) = make(dir.path(), "first-password-123");
        let junk = dir.path().join("notes.txt");
        std::fs::write(&junk, b"these are not the keys you are looking for").unwrap();
        assert!(restore(&paths, &junk).is_err());
        assert!(restore(&paths, &dir.path().join("missing.db")).is_err());
        assert_eq!(vault_id_of(&paths.vault).unwrap(), id);
        assert!(!dir.path().join("vault.db.restoring").exists());
    }

    #[test]
    fn a_restore_onto_an_empty_place_needs_no_vault_there() {
        let old = tempfile::tempdir().unwrap();
        let (old_paths, old_id) = make(old.path(), "old-password-1234");
        let copy = old.path().join("copy.db");
        backup(&old_paths, &copy).unwrap();
        let fresh = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_vault_file(&fresh.path().join("sub").join("vault.db"));
        let done = restore(&paths, &copy).unwrap();
        assert_eq!(done.vault_id, old_id);
        assert!(done.previous.is_none());
    }
}
