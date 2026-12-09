//! What `outlayer wallet-contract` keeps on this machine, per network and
//! wallet.
//!
//! Secrets of 32 bytes each: the agent's seed, and between `setup` and
//! `collect` the secret of the setup's one-time key (while a setup is being
//! opened, the secret of the key it is opened with). They are kept in the
//! platform's own store where there is one, chosen when the CLI is built: the
//! login keychain on macOS, the Credential Manager on Windows, each item named
//! by the network and the wallet; and on every other system files only their
//! owner reads (`agent-seed.json`, `wallet-contract-setup-key.json`,
//! `wallet-contract-setup-key-pending.json` in `~/.outlayer/<network>/`, mode
//! `0600`), each naming the wallet it is of. No store falls back to another.
//!
//! `OUTLAYER_AGENT_SEED` (64 characters of lowercase hex) is read in place of
//! the stored seed, for a container that has no store.
//!
//! A process running as the same user, the agent included, can read every one
//! of these: the keychain item, the file, the environment. The store keeps the
//! seed from other users of the machine and from backups of plain files, not
//! from the agent's own programs.
//!
//! Beside the secrets, in plain files of the same mode: which wallet contract
//! the seed is the agent's key of (`wallet-contract.json`), and the request
//! hash signed under each operation id (`wallet-contract-signed/`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config;

/// 32 secret bytes, wiped when dropped.
pub(crate) type Secret = Zeroizing<[u8; 32]>;

/// Read in place of the stored seed when it is set.
pub(crate) const SEED_VARIABLE: &str = "OUTLAYER_AGENT_SEED";

/// The secrets of a wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    /// The seed of the agent's ML-DSA-65 key.
    AgentSeed,
    /// The secret of the one-time X-Wing key the wallet's setup was opened with.
    SetupKey,
    /// The secret of a one-time key a setup is being opened with: the API has
    /// not answered that it took it. It becomes [`Slot::SetupKey`] when it has.
    PendingSetupKey,
}

/// A wallet id names a keychain item and is written into a file: an id with a
/// `:` (the separator of an item's name) or a control character is refused.
pub(crate) fn check_wallet_id(wallet_id: &str) -> Result<()> {
    if wallet_id.is_empty() || wallet_id.len() > 128 || wallet_id.chars().any(|c| c == ':' || c.is_control()) {
        anyhow::bail!("--wallet-id is the agent's OutLayer wallet id, as `register` answered it: {wallet_id:?} is not one");
    }
    Ok(())
}

/// The directory of a network's files: `~/.outlayer/<network>`.
pub(crate) fn network_dir(network: &str) -> Result<PathBuf> {
    Ok(config::outlayer_home()?.join(network))
}

fn secret_from_hex(text: &str) -> Option<Secret> {
    custody_core::text::hex::<32>(text).map(Zeroizing::new)
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod platform {
    use super::*;

    const SERVICE: &str = "outlayer-cli";

    fn entry(network: &str, wallet_id: &str, slot: Slot) -> Result<keyring::Entry> {
        let name = match slot {
            Slot::AgentSeed => "agent-seed",
            Slot::SetupKey => "setup-key",
            Slot::PendingSetupKey => "setup-key-pending",
        };
        keyring::Entry::new(SERVICE, &format!("{network}:{wallet_id}:wallet-contract:{name}"))
            .context("Could not open the system's credential store")
    }

    pub(crate) fn get(network: &str, wallet_id: &str, slot: Slot) -> Result<Option<Secret>> {
        match entry(network, wallet_id, slot)?.get_secret() {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let secret: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    anyhow::anyhow!("The item in the system's credential store is not 32 bytes")
                })?;
                Ok(Some(Zeroizing::new(secret)))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e).context("Could not read the system's credential store"),
        }
    }

    pub(crate) fn set(network: &str, wallet_id: &str, slot: Slot, secret: &Secret) -> Result<()> {
        entry(network, wallet_id, slot)?
            .set_secret(secret.as_slice())
            .context("Could not write to the system's credential store")
    }

    pub(crate) fn delete(network: &str, wallet_id: &str, slot: Slot) -> Result<()> {
        match entry(network, wallet_id, slot)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e).context("Could not delete from the system's credential store"),
        }
    }

    pub(crate) fn place(_network: &str) -> Result<String> {
        Ok("the system's credential store".to_string())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;

    pub(crate) fn get(network: &str, wallet_id: &str, slot: Slot) -> Result<Option<Secret>> {
        files::get(&network_dir(network)?, wallet_id, slot)
    }

    pub(crate) fn set(network: &str, wallet_id: &str, slot: Slot, secret: &Secret) -> Result<()> {
        files::set(&network_dir(network)?, wallet_id, slot, secret)
    }

    pub(crate) fn delete(network: &str, wallet_id: &str, slot: Slot) -> Result<()> {
        files::delete(&network_dir(network)?, wallet_id, slot)
    }

    pub(crate) fn place(network: &str) -> Result<String> {
        Ok(files::path(&network_dir(network)?, Slot::AgentSeed).display().to_string())
    }
}

/// The store of a system with no credential store of its own: one file per
/// secret, owner-only from the moment it exists. A directory holds the
/// secrets of one wallet; a file of another wallet is an error to every
/// reader and writer but `delete` of that wallet, never a secret to use or
/// to replace.
#[cfg(any(test, not(any(target_os = "macos", target_os = "windows"))))]
pub(crate) mod files {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Stored {
        /// The wallet the secret is of.
        wallet_id: String,
        /// 32 bytes in lowercase hex.
        secret: String,
    }

    impl Drop for Stored {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.secret);
        }
    }

    pub(crate) fn path(dir: &Path, slot: Slot) -> PathBuf {
        dir.join(match slot {
            Slot::AgentSeed => "agent-seed.json",
            Slot::SetupKey => "wallet-contract-setup-key.json",
            Slot::PendingSetupKey => "wallet-contract-setup-key-pending.json",
        })
    }

    fn not_of_another_wallet(path: &Path, stored: &str, wallet_id: &str) -> Result<()> {
        if stored != wallet_id {
            anyhow::bail!(
                "{} holds a secret of the wallet {stored:?}, not of {wallet_id:?}: this directory keeps \
                 one wallet's key. Use another OUTLAYER_HOME for this wallet, or remove the other \
                 one's with `outlayer wallet-contract forget --wallet-id <its id>`",
                path.display()
            );
        }
        Ok(())
    }

    /// Refuses when the file of `slot` is a stored secret of another wallet.
    /// A file that is no stored secret holds nothing to keep.
    fn refuse_other_wallet(dir: &Path, wallet_id: &str, slot: Slot) -> Result<()> {
        let path = path(dir, slot);
        let Ok(text) = std::fs::read_to_string(&path).map(Zeroizing::new) else { return Ok(()) };
        match serde_json::from_str::<Stored>(&text) {
            Ok(stored) => not_of_another_wallet(&path, &stored.wallet_id, wallet_id),
            Err(_) => Ok(()),
        }
    }

    pub(crate) fn get(dir: &Path, wallet_id: &str, slot: Slot) -> Result<Option<Secret>> {
        let path = path(dir, slot);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => Zeroizing::new(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("Could not read {}", path.display())),
        };
        let stored: Stored = serde_json::from_str(&text)
            .map_err(|_| anyhow::anyhow!("{} is not a stored secret", path.display()))?;
        not_of_another_wallet(&path, &stored.wallet_id, wallet_id)?;
        secret_from_hex(&stored.secret)
            .map(Some)
            .with_context(|| format!("{} does not hold 32 bytes in lowercase hex", path.display()))
    }

    pub(crate) fn set(dir: &Path, wallet_id: &str, slot: Slot, secret: &Secret) -> Result<()> {
        // A secret of another wallet in this place is refused, not replaced.
        refuse_other_wallet(dir, wallet_id, slot)?;
        let stored = Stored { wallet_id: wallet_id.to_string(), secret: hex::encode(secret.as_slice()) };
        let text = Zeroizing::new(serde_json::to_string(&stored)?);
        config::write_owner_only(&path(dir, slot), text.as_bytes())
    }

    pub(crate) fn delete(dir: &Path, wallet_id: &str, slot: Slot) -> Result<()> {
        // Only this wallet's: a secret of another wallet is refused, not removed.
        refuse_other_wallet(dir, wallet_id, slot)?;
        let path = path(dir, slot);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("Could not delete {}", path.display())),
        }
    }
}

/// The secrets of one wallet on one network, in this machine's store.
pub(crate) struct Store {
    network: String,
    wallet_id: String,
    /// A directory the file store is used in, for a test: no test touches
    /// the system's credential store.
    #[cfg(test)]
    test_dir: Option<PathBuf>,
}

impl Store {
    pub(crate) fn of(network: &str, wallet_id: &str) -> Result<Self> {
        check_wallet_id(wallet_id)?;
        Ok(Self {
            network: network.to_string(),
            wallet_id: wallet_id.to_string(),
            #[cfg(test)]
            test_dir: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn in_dir(dir: &Path, wallet_id: &str) -> Self {
        Self { network: "testnet".to_string(), wallet_id: wallet_id.to_string(), test_dir: Some(dir.to_path_buf()) }
    }

    pub(crate) fn wallet_id(&self) -> &str {
        &self.wallet_id
    }

    /// The directory of the network's plain files: the record, and what was signed.
    pub(crate) fn dir(&self) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(dir) = &self.test_dir {
            return Ok(dir.clone());
        }
        network_dir(&self.network)
    }

    /// The stored secret of `slot`, or none.
    pub(crate) fn get(&self, slot: Slot) -> Result<Option<Secret>> {
        #[cfg(test)]
        if let Some(dir) = &self.test_dir {
            return files::get(dir, &self.wallet_id, slot);
        }
        platform::get(&self.network, &self.wallet_id, slot)
    }

    fn write(&self, slot: Slot, secret: &Secret) -> Result<()> {
        #[cfg(test)]
        if let Some(dir) = &self.test_dir {
            return files::set(dir, &self.wallet_id, slot, secret);
        }
        platform::set(&self.network, &self.wallet_id, slot, secret)
    }

    /// Store `secret` in `slot` and read it back through a new handle: a
    /// store that reports a write and returns something else has stored
    /// nothing.
    pub(crate) fn set(&self, slot: Slot, secret: &Secret) -> Result<()> {
        self.write(slot, secret)?;
        match self.get(slot)? {
            Some(read) if *read == **secret => Ok(()),
            _ => anyhow::bail!("The secret was written to {} and did not read back. Nothing was stored", self.place()?),
        }
    }

    pub(crate) fn delete(&self, slot: Slot) -> Result<()> {
        #[cfg(test)]
        if let Some(dir) = &self.test_dir {
            return files::delete(dir, &self.wallet_id, slot);
        }
        platform::delete(&self.network, &self.wallet_id, slot)
    }

    /// Where the wallet's seed is kept, for a person to read.
    pub(crate) fn place(&self) -> Result<String> {
        #[cfg(test)]
        if let Some(dir) = &self.test_dir {
            return Ok(files::path(dir, Slot::AgentSeed).display().to_string());
        }
        platform::place(&self.network)
    }
}

/// The seed to use: the variable's when it is set, the stored one otherwise.
/// A variable that is set and is not a seed (not text, or not 64 characters
/// of lowercase hex) is an error, never a reason to use another seed.
pub(crate) fn chosen_seed(
    from_variable: Option<std::ffi::OsString>,
    stored: impl FnOnce() -> Result<Option<Secret>>,
) -> Result<Secret> {
    if let Some(value) = from_variable {
        let text = value.into_string().map(Zeroizing::new).ok();
        return text.as_deref().and_then(|text| secret_from_hex(text)).with_context(|| {
            format!("{SEED_VARIABLE} is set and is not 32 bytes in lowercase hex (64 characters)")
        });
    }
    stored()?.with_context(|| {
        format!(
            "This machine holds no agent key. Run `outlayer wallet-contract setup --owner <account> \
             --wallet-id <id>`, or set {SEED_VARIABLE}"
        )
    })
}

/// The agent's seed of `network`: the variable's, or the stored seed of the
/// wallet `collect` wrote down.
pub(crate) fn agent_seed(network: &str) -> Result<Secret> {
    chosen_seed(std::env::var_os(SEED_VARIABLE), || match load_record(&network_dir(network)?)? {
        Some(record) => Store::of(network, &record.wallet_id)?.get(Slot::AgentSeed),
        None => Ok(None),
    })
}

// ── Which wallet contract the seed is the agent's key of ───────────────

/// What `collect` verified and wrote down. None of it is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    /// The wallet contract's account.
    pub account: String,
    /// The agent's OutLayer wallet id.
    pub wallet_id: String,
    /// The wallet's owner account.
    pub owner: String,
    /// The hash of the agent's public key, hex.
    pub agent_key_hash: String,
    /// The hash of the TEE's public key, hex.
    pub tee_key_hash: String,
}

fn record_path(dir: &Path) -> PathBuf {
    dir.join("wallet-contract.json")
}

/// Refuses when `dir` has the record of another wallet than `wallet_id`: a
/// directory keeps one wallet's key, and taking another's would leave the
/// first one's without its record.
pub(crate) fn check_no_other_wallet(dir: &Path, wallet_id: &str) -> Result<()> {
    match load_record(dir)? {
        Some(record) if record.wallet_id != wallet_id => anyhow::bail!(
            "This machine already holds the agent key of the wallet {:?} ({}) in {}. Nothing was \
             asked of the API. Use another OUTLAYER_HOME for the wallet {wallet_id:?}, or remove the \
             other key with `outlayer wallet-contract forget` if it is no longer used",
            record.wallet_id,
            record.account,
            dir.display()
        ),
        _ => Ok(()),
    }
}

pub(crate) fn save_record(dir: &Path, record: &Record) -> Result<()> {
    config::write_owner_only(&record_path(dir), serde_json::to_string_pretty(record)?.as_bytes())
}

pub(crate) fn load_record(dir: &Path) -> Result<Option<Record>> {
    let path = record_path(dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .with_context(|| format!("{} is not a wallet contract's record", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("Could not read {}", path.display())),
    }
}

pub(crate) fn delete_record(dir: &Path) -> Result<()> {
    let path = record_path(dir);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("Could not delete {}", path.display())),
    }
}

// ── What was signed under each operation id ────────────────────────────

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    account: String,
    id: String,
    /// The request's hash, hex.
    request_hash: String,
}

/// Write down that the request `request_hash` is the one signed for the
/// operation `id` of the wallet contract `account`, or confirm that it is the
/// one written down before. An operation has one request: a second request
/// under the same id would be a second move for one thing the agent asked,
/// so it is refused, and the agent's half is made for the first alone.
///
/// One file per operation, created only if it is not there, so two processes
/// signing at once cannot both write.
pub(crate) fn record_signed(dir: &Path, account: &str, id: &str, request_hash: &[u8; 32]) -> Result<()> {
    let dir = dir.join("wallet-contract-signed");
    config::create_owner_only_dir(&dir)?;
    let name = hex::encode(Sha256::digest([account.as_bytes(), &[0], id.as_bytes()].concat()));
    let path = dir.join(format!("{name}.json"));
    let signed = Signed {
        account: account.to_string(),
        id: id.to_string(),
        request_hash: hex::encode(request_hash),
    };

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(serde_json::to_string(&signed)?.as_bytes())
                .with_context(|| format!("Could not write {}", path.display()))?;
            file.sync_all().with_context(|| format!("Could not write {}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("Could not read {}", path.display()))?;
            if text.is_empty() {
                anyhow::bail!(
                    "{} is empty: a signing for the operation {id:?} stopped before its request was \
                     written down, so which request it was for is not known. Nothing was signed. Ask \
                     for what you need under a new id",
                    path.display()
                );
            }
            let before: Signed = serde_json::from_str(&text).with_context(|| {
                format!(
                    "{} is not a record of a signed request. Nothing was signed for {id:?}",
                    path.display()
                )
            })?;
            if before.account != account || before.id != id || before.request_hash != signed.request_hash {
                anyhow::bail!(
                    "A request with another hash ({}) was already signed for the operation {id:?} of \
                     {account}. An operation has one request; this one ({}) was not signed. Ask for \
                     what you need under a new id",
                    before.request_hash,
                    signed.request_hash
                );
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("Could not write {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

    fn secret(byte: u8) -> Secret {
        Zeroizing::new([byte; 32])
    }

    /// A stored secret reads back, is replaced by the next one, and is gone
    /// once deleted; its file is the owner's alone from the start.
    #[test]
    fn the_file_store_keeps_a_secret_owner_only_and_reads_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("testnet");
        assert!(files::get(&dir, W, Slot::AgentSeed).unwrap().is_none());

        files::set(&dir, W, Slot::AgentSeed, &secret(0xa1)).unwrap();
        assert_eq!(files::get(&dir, W, Slot::AgentSeed).unwrap().unwrap(), secret(0xa1));
        assert!(files::get(&dir, W, Slot::SetupKey).unwrap().is_none(), "the slots are apart");
        assert!(files::get(&dir, W, Slot::PendingSetupKey).unwrap().is_none(), "the slots are apart");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(files::path(&dir, Slot::AgentSeed)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        files::set(&dir, W, Slot::AgentSeed, &secret(0xb2)).unwrap();
        assert_eq!(files::get(&dir, W, Slot::AgentSeed).unwrap().unwrap(), secret(0xb2));
        // nothing of the write is left beside the file
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["agent-seed.json"]);

        files::delete(&dir, W, Slot::AgentSeed).unwrap();
        assert!(files::get(&dir, W, Slot::AgentSeed).unwrap().is_none());
        files::delete(&dir, W, Slot::AgentSeed).unwrap();
    }

    /// A directory this store makes is its owner's alone.
    #[cfg(unix)]
    #[test]
    fn a_new_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("outlayer").join("testnet");
        files::set(&dir, W, Slot::AgentSeed, &secret(1)).unwrap();
        record_signed(&dir, "a.near", "x", &[1; 32]).unwrap();
        for made in [home.path().join("outlayer"), dir.clone(), dir.join("wallet-contract-signed")] {
            assert_eq!(std::fs::metadata(&made).unwrap().permissions().mode() & 0o777, 0o700, "{}", made.display());
        }
    }

    /// A directory keeps one wallet's secrets: another wallet reads none of
    /// them, replaces none and removes none.
    #[test]
    fn a_secret_of_another_wallet_is_neither_read_nor_replaced_nor_removed() {
        let dir = tempfile::tempdir().unwrap();
        files::set(dir.path(), W, Slot::AgentSeed, &secret(1)).unwrap();
        for result in [
            files::get(dir.path(), "other-wallet", Slot::AgentSeed).map(|_| ()),
            files::set(dir.path(), "other-wallet", Slot::AgentSeed, &secret(2)),
            files::delete(dir.path(), "other-wallet", Slot::AgentSeed),
        ] {
            let e = result.unwrap_err().to_string();
            assert!(e.contains("holds a secret of the wallet") && e.contains("other-wallet"), "{e}");
        }
        assert_eq!(files::get(dir.path(), W, Slot::AgentSeed).unwrap().unwrap(), secret(1));
    }

    #[test]
    fn a_wallet_id_that_would_break_an_items_name_is_refused() {
        check_wallet_id(W).unwrap();
        for id in ["", "a:b", "a\nb", &"a".repeat(129)] {
            assert!(check_wallet_id(id).is_err(), "{id:?}");
        }
    }

    /// A file that was there with a wider mode is narrowed, not written as it is.
    #[cfg(unix)]
    #[test]
    fn a_file_left_readable_by_others_is_narrowed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = files::path(dir.path(), Slot::AgentSeed);
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        files::set(dir.path(), W, Slot::AgentSeed, &secret(7)).unwrap();
        assert_eq!(files::get(dir.path(), W, Slot::AgentSeed).unwrap().unwrap(), secret(7));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// A file that is not a stored secret is an error, never an empty store:
    /// `collect` must not take it for "nothing stored yet" and move on.
    #[test]
    fn a_file_that_is_not_a_secret_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let upper = format!(r#"{{"wallet_id":"{W}","secret":"{}"}}"#, "A1".repeat(32));
        let no_wallet = format!(r#"{{"secret":"{}"}}"#, "a1".repeat(32));
        for text in ["", "{}", r#"{"wallet_id":"w","secret":"a1"}"#, upper.as_str(), no_wallet.as_str()] {
            std::fs::write(files::path(dir.path(), Slot::AgentSeed), text).unwrap();
            assert!(files::get(dir.path(), W, Slot::AgentSeed).is_err(), "{text}");
        }
    }

    /// The variable wins over the store, and a variable that is not a seed
    /// is refused instead of the stored seed being used in its place.
    #[test]
    fn the_variable_is_read_in_place_of_the_store() {
        let stored = || Ok(Some(secret(1)));
        assert_eq!(chosen_seed(None, stored).unwrap(), secret(1));
        assert_eq!(chosen_seed(Some("a1".repeat(32).into()), stored).unwrap(), secret(0xa1));
        for text in ["", "a1", &"A1".repeat(32), &"a1".repeat(33)] {
            let e = chosen_seed(Some(text.into()), stored).unwrap_err().to_string();
            assert!(e.contains(SEED_VARIABLE), "{e}");
            assert!(!e.contains(text) || text.is_empty(), "the value is not printed: {e}");
        }
        let e = chosen_seed(None, || Ok(None)).unwrap_err().to_string();
        assert!(e.contains("holds no agent key"), "{e}");

        // set and not text: an error, not "unset"
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let not_text = std::ffi::OsString::from_vec(vec![0xff; 64]);
            let e = chosen_seed(Some(not_text), stored).unwrap_err().to_string();
            assert!(e.contains(SEED_VARIABLE), "{e}");
        }
    }

    /// The record of another wallet stops a setup before anything is asked.
    #[test]
    fn the_record_of_another_wallet_is_in_the_way() {
        let dir = tempfile::tempdir().unwrap();
        check_no_other_wallet(dir.path(), W).unwrap();
        let record = Record {
            account: "trader.alice.near".to_string(),
            wallet_id: W.to_string(),
            owner: "alice.near".to_string(),
            agent_key_hash: "ce".repeat(32),
            tee_key_hash: "e5".repeat(32),
        };
        save_record(dir.path(), &record).unwrap();
        check_no_other_wallet(dir.path(), W).unwrap();
        let e = check_no_other_wallet(dir.path(), "other-wallet").unwrap_err().to_string();
        assert!(e.contains("already holds the agent key") && e.contains("trader.alice.near"), "{e}");
    }

    #[test]
    fn the_record_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_record(dir.path()).unwrap().is_none());
        let record = Record {
            account: "trader.alice.near".to_string(),
            wallet_id: "7c9e6679-7425-40de-944b-e07fc1f90ae7".to_string(),
            owner: "alice.near".to_string(),
            agent_key_hash: "ce".repeat(32),
            tee_key_hash: "e5".repeat(32),
        };
        save_record(dir.path(), &record).unwrap();
        assert_eq!(load_record(dir.path()).unwrap().unwrap(), record);
        delete_record(dir.path()).unwrap();
        assert!(load_record(dir.path()).unwrap().is_none());
    }

    /// One request per operation id: the same hash again is the same
    /// request, another hash is refused, and another id or another wallet
    /// contract is another operation.
    #[test]
    fn a_second_hash_under_one_operation_id_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (account, first, second) = ("trader.alice.near", [1u8; 32], [2u8; 32]);

        record_signed(dir.path(), account, "pay-1", &first).unwrap();
        record_signed(dir.path(), account, "pay-1", &first).unwrap();

        let e = record_signed(dir.path(), account, "pay-1", &second).unwrap_err().to_string();
        assert!(e.contains("another hash") && e.contains("pay-1"), "{e}");
        // the refusal changed nothing
        record_signed(dir.path(), account, "pay-1", &first).unwrap();

        record_signed(dir.path(), account, "pay-2", &second).unwrap();
        record_signed(dir.path(), "other.alice.near", "pay-1", &second).unwrap();
    }

    /// `a` + `b.c` and `a.b` + `c` are different operations.
    #[test]
    fn the_account_and_the_id_do_not_run_together() {
        let dir = tempfile::tempdir().unwrap();
        record_signed(dir.path(), "a.near", "x-1", &[1; 32]).unwrap();
        record_signed(dir.path(), "a.nearx", "-1", &[2; 32]).unwrap();
    }

    /// A record that cannot be read signs nothing: it may be the record of
    /// another request.
    #[test]
    fn an_unreadable_record_refuses() {
        let dir = tempfile::tempdir().unwrap();
        record_signed(dir.path(), "a.near", "x", &[1; 32]).unwrap();
        let file = std::fs::read_dir(dir.path().join("wallet-contract-signed")).unwrap().next().unwrap().unwrap();
        std::fs::write(file.path(), "{").unwrap();
        let e = record_signed(dir.path(), "a.near", "x", &[1; 32]).unwrap_err().to_string();
        assert!(e.contains("is not a record of a signed request"), "{e}");
        // a signing that stopped between creating the record and writing it
        std::fs::write(file.path(), "").unwrap();
        let e = record_signed(dir.path(), "a.near", "x", &[1; 32]).unwrap_err().to_string();
        assert!(e.contains("is empty") && e.contains("under a new id"), "{e}");
    }
}
