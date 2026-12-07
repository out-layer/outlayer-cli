//! What the agent holds a finished setup to before it takes a key from it.
//!
//! The API carries the setup and could be anyone's. So nothing of it is taken
//! on the API's word: the sealed bytes open only with the agent's one-time
//! key; the owner's signature must be over the message the agent builds
//! itself for the owner it was told by its operator; the hash of the TEE's
//! key must be stated by a keystore for this owner, this wallet, the standard
//! and a root this build of the CLI accepts; and the account must be one this
//! owner's setup can make. Each check here is pure; what is read from the
//! chain (the owner's access key, the keystore's approval, the account's
//! build and pair) is read by the caller and passed in.

use anyhow::{Context, Result};
use custody_core::{
    deterministic::deterministic_account,
    halves::KeyHashPair,
    keys::{agent_key_seed, key, key_hash, public_key, PUBLIC_KEY_LEN},
    nep413::is_agent_key_signature,
    seal::{self, OwnerSignature, SEALED_LEN},
    standard::{KeyRoot, WalletStandard},
    statement::Statement,
    text,
};
use serde::Deserialize;

use super::store::Secret;

/// The standard of the wallet contracts the CLI signs for.
pub(crate) const STANDARD: WalletStandard = WalletStandard::TwoKeyMlDsa65;

/// What `GET /wallet/v1/contract/key` answers about the TEE's key.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TeeKeyAnswer {
    /// The hash of the TEE's ML-DSA-65 public key, hex.
    pub tee_key_hash: String,
    pub standard: String,
    pub root: String,
    /// `owner:<account>:<generation>`.
    pub scope: String,
    /// The keystore's registration key, `ed25519:<base58>`.
    pub keystore_public_key: String,
    /// Its Ed25519 signature over the statement, hex.
    pub tee_key_signature: String,
}

/// The owner's signature a setup carries, opened for the wallet `wallet_id`
/// with the one of this machine's one-time keys (`secrets`) it was sealed to.
pub(crate) fn open_sealed(secrets: &[Secret], wallet_id: &str, sealed_base64: &str) -> Result<OwnerSignature> {
    if secrets.is_empty() {
        anyhow::bail!(
            "This machine holds no one-time key of a setup of this wallet: the setup was opened \
             elsewhere, or its key was removed. Run `outlayer wallet-contract setup` for a new one"
        );
    }
    let sealed = text::base64::<SEALED_LEN>(sealed_base64).context(
        "The setup's sealed key is not a sealed owner's signature: 1233 bytes in base64 with padding",
    )?;
    secrets.iter().find_map(|secret| seal::open(secret, wallet_id, &sealed)).context(
        "The setup's sealed key does not open: it was sealed to another one-time key than the one \
         this machine made, or for another wallet. Run `outlayer wallet-contract setup` for a new one",
    )
}

/// The agent's seed, from the owner's signature a setup carried: the
/// signature must be the owner key's over the agent key's message of `owner`
/// and `wallet_id`, and the key it makes must be the one the API recorded
/// (`agent_public_key`, base64). That the owner key is a full-access key of
/// `owner` is the caller's to read from the chain.
pub(crate) fn seed_of(
    signed: &OwnerSignature,
    owner: &str,
    wallet_id: &str,
    agent_public_key: &str,
) -> Result<Secret> {
    if !is_agent_key_signature(&signed.public_key, &signed.signature, owner, wallet_id) {
        anyhow::bail!(
            "The owner's signature in the setup is not a signature of the agent key's message for \
             {owner}'s wallet {wallet_id}. Nothing was taken"
        );
    }
    let seed = Secret::new(agent_key_seed(&signed.signature, owner, wallet_id));
    let recorded = text::base64::<PUBLIC_KEY_LEN>(agent_public_key)
        .context("The agent's public key in the setup is not 1952 bytes in base64 with padding")?;
    if public_key(&key(&seed)) != recorded {
        anyhow::bail!(
            "The key the owner's signature makes is not the agent's key the API recorded. Nothing was taken"
        );
    }
    Ok(seed)
}

/// The hash of the agent's public key of `seed`.
pub(crate) fn agent_key_hash(seed: &Secret) -> [u8; 32] {
    key_hash(&public_key(&key(seed)))
}

/// A keystore's statement, verified: the hash of the TEE's key, and the key
/// of the keystore that stated it, which the caller asks the DAO about.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StatedTeeKey {
    pub tee_key_hash: [u8; 32],
    /// `ed25519:<base58>`, as the DAO's `is_keystore_approved` takes it.
    pub keystore_public_key: String,
}

/// The TEE key `answer` states, when its signature is the named keystore's
/// over the statement the agent builds itself: for the DAO `dao`, an owner
/// scope of `owner`, the wallet `wallet_id`, the standard of this CLI and a
/// root it accepts for a new wallet contract.
pub(crate) fn stated_tee_key(
    answer: &TeeKeyAnswer,
    dao: &str,
    owner: &str,
    wallet_id: &str,
) -> Result<StatedTeeKey> {
    let tee_key_hash = text::hex::<32>(&answer.tee_key_hash)
        .context("The hash of the TEE's key in the answer is not 32 bytes in lowercase hex")?;
    if WalletStandard::parse(&answer.standard) != Some(STANDARD) {
        anyhow::bail!(
            "The TEE's key is stated for the standard {:?}, and this CLI signs for `{STANDARD}`. \
             Nothing was taken",
            answer.standard
        );
    }
    let root = KeyRoot::parse(&answer.root)
        .filter(|root| KeyRoot::FOR_NEW_WALLETS.contains(root))
        .with_context(|| {
            format!(
                "The TEE's key is stated under the root {:?}, which is not one this CLI accepts for \
                 a new wallet contract ({}). Nothing was taken",
                answer.root,
                KeyRoot::FOR_NEW_WALLETS.iter().map(|root| root.name()).collect::<Vec<_>>().join(", ")
            )
        })?;
    let generation = answer.scope.strip_prefix(&format!("owner:{owner}:")).unwrap_or("");
    if generation.is_empty()
        || generation.starts_with('0')
        || !generation.bytes().all(|b| b.is_ascii_digit())
    {
        anyhow::bail!(
            "The TEE's key is stated for the scope {:?}, not for an owner scope of {owner}. Nothing was taken",
            answer.scope
        );
    }
    let keystore_key: [u8; 32] = answer
        .keystore_public_key
        .strip_prefix("ed25519:")
        .and_then(|key| bs58::decode(key).into_vec().ok())
        .and_then(|key| key.try_into().ok())
        .context("The keystore's key in the answer is not an `ed25519:<base58>` key")?;
    let signature = text::hex::<64>(&answer.tee_key_signature)
        .context("The keystore's signature in the answer is not 64 bytes in lowercase hex")?;

    let statement =
        Statement { dao, scope: &answer.scope, wallet_id, standard: STANDARD, root, tee_hash: tee_key_hash };
    if !statement.verify(&keystore_key, &signature) {
        anyhow::bail!(
            "The keystore's signature does not state this TEE key for {owner}'s wallet {wallet_id} \
             under {dao}. Nothing was taken"
        );
    }
    Ok(StatedTeeKey { tee_key_hash, keystore_public_key: answer.keystore_public_key.clone() })
}

/// Whether `account` has the form of a NEP-616 address: `0s` and 40
/// characters of lowercase hex.
fn is_deterministic(account: &str) -> bool {
    account.len() == 42
        && account.starts_with("0s")
        && account[2..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Refuses `account` unless it is one `owner`'s setup of `pair` can make: the
/// `0s` address of the pair on a build of this CLI's list (the address
/// commits to the build and the whole first state, so nothing else runs
/// there), `owner` itself, or an account under `owner`. The API names the
/// account, and a contract anyone deployed can answer with this pair.
pub(crate) fn check_account(account: &str, owner: &str, pair: &KeyHashPair) -> Result<()> {
    // The API names the account: it has an account id's form before it is
    // compared, read from the chain or shown.
    let of_an_id = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_');
    if !(2..=64).contains(&account.len()) || !account.bytes().all(of_an_id) {
        anyhow::bail!("The finished setup names {account:?}, which is not a NEAR account id. Nothing was taken");
    }
    if is_deterministic(account) {
        if !STANDARD.builds().any(|build| deterministic_account(build, pair) == account) {
            anyhow::bail!(
                "{account} is not the `0s` address of the agent's key and this wallet's TEE key on \
                 a build this CLI knows. Nothing was taken"
            );
        }
        return Ok(());
    }
    if account != owner && !account.ends_with(&format!(".{owner}")) {
        anyhow::bail!(
            "{account} is not the `0s` address of the agent's key and this wallet's TEE key, \
             {owner}, or an account under {owner}. Nothing was taken"
        );
    }
    Ok(())
}

/// Refuses unless the account, as the chain shows it, runs a build of this
/// CLI's list (`code_hash`, base58, as the RPC gives it; none for an account
/// with no contract) and holds exactly `pair` (`w_public_key`'s answer).
pub(crate) fn check_on_chain(
    account: &str,
    code_hash: Option<&str>,
    pair_on_chain: &str,
    pair: &KeyHashPair,
) -> Result<()> {
    let build: Option<[u8; 32]> =
        code_hash.and_then(|hash| bs58::decode(hash).into_vec().ok()).and_then(|hash| hash.try_into().ok());
    match build {
        None => anyhow::bail!("{account} runs no contract on chain. Nothing was taken"),
        Some(build) if WalletStandard::of_build(&build) != Some(STANDARD) => anyhow::bail!(
            "{account} runs the build {}, which is not a `{STANDARD}` wallet contract this CLI \
             knows. Update the CLI if the keystore DAO approved a newer build. Nothing was taken",
            code_hash.unwrap_or_default()
        ),
        Some(_) => {}
    }
    if KeyHashPair::parse(pair_on_chain) != Some(*pair) {
        anyhow::bail!(
            "{account} holds another pair of key hashes on chain than those of the agent's key and \
             this wallet's TEE key. Nothing was taken"
        );
    }
    Ok(())
}

/// Refuses unless the account's build (`code_hash`, base58) is on the keystore
/// DAO's list of approved wallet contract builds as it stands now.
pub(crate) fn check_build_approved(account: &str, code_hash: Option<&str>, approved: &[String], dao: &str) -> Result<()> {
    match code_hash {
        Some(hash) if approved.iter().any(|build| build == hash) => Ok(()),
        _ => anyhow::bail!(
            "{account} runs the build {}, which {dao} does not approve now: no keystore signs for it. \
             Nothing was taken",
            code_hash.unwrap_or("none")
        ),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;

    const SEAL: &str = include_str!("vectors/seal.json");
    const STATEMENT: &str = include_str!("vectors/statement.json");
    const DETERMINISTIC: &str = include_str!("vectors/deterministic.json");
    const NEP413: &str = include_str!("vectors/nep413_agent_key_vector.json");
    const KEYS: &str = include_str!("vectors/keys.json");

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn s<'a>(vector: &'a Value, field: &str) -> &'a str {
        vector[field].as_str().unwrap_or_else(|| panic!("{field}"))
    }

    fn base64(bytes: impl AsRef<[u8]>) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// The vectors are custody-core's own, byte for byte.
    #[test]
    fn the_vectors_are_custody_cores() {
        for (text, digest) in [
            (SEAL, "21520b9117688e5c2461ab8f4fd058dd35e5f8fae75bdbe767cd6fc62801f84c"),
            (STATEMENT, "37034cdeb500d9835a487edf2df541670c548a798facfa631df5ca2a09028bdc"),
            (DETERMINISTIC, "2c7173f61c2753e977f29802793510be216e0306e5877cdeb0ee982c0d9bb14d"),
            (NEP413, "7d63319f8eba72d247dba7a0137ae1d4d96a84a26e3152ec4c59e77bb0abc17e"),
            (KEYS, "9fd6cf50442a75c30c86bbce4655eeb636bd148635970b1420c2940414f0bc5f"),
        ] {
            assert_eq!(hex::encode(Sha256::digest(text)), digest);
        }
    }

    fn seal_secret(vector: &Value) -> Secret {
        Secret::new(text::hex(s(vector, "recipient_secret")).unwrap())
    }

    /// The vector's seal opens to the owner's signature, the signature is the
    /// owner's over the agent key's message, and the seed it makes is the
    /// vector's.
    #[test]
    fn the_vector_seal_opens_to_the_vector_seed() {
        let v = json(SEAL);
        let (owner, wallet_id) = (s(&v, "owner"), s(&v, "wallet_id"));
        let secret = seal_secret(&v);
        assert_eq!(base64(seal::recipient_key(&secret)), s(&v, "recipient_public_key"));
        assert_eq!(
            hex::encode(seal::recipient_key_hash(&seal::recipient_key(&secret))),
            s(&v, "recipient_key_hash")
        );

        let signed = open_sealed(std::slice::from_ref(&secret), wallet_id, s(&v, "sealed")).unwrap();
        assert_eq!(hex::encode(signed.signature), s(&v, "owner_signature"));
        assert_eq!(hex::encode(signed.public_key), s(&v, "owner_public_key"));

        let expected: [u8; 32] = text::hex(s(&v, "agent_seed")).unwrap();
        let agent_public_key = base64(public_key(&key(&expected)));
        let seed = seed_of(&signed, owner, wallet_id, &agent_public_key).unwrap();
        assert_eq!(*seed, expected);

        // for another owner or wallet the signature is not the agent key's message
        for (owner, wallet_id) in [("bob.near", wallet_id), (owner, "00000000-0000-0000-0000-000000000000")] {
            let e = seed_of(&signed, owner, wallet_id, &agent_public_key).unwrap_err().to_string();
            assert!(e.contains("not a signature of the agent key's message"), "{e}");
        }
        // the API recorded another key
        let another = base64(public_key(&key(&[7; 32])));
        let e = seed_of(&signed, owner, wallet_id, &another).unwrap_err().to_string();
        assert!(e.contains("not the agent's key the API recorded"), "{e}");
        assert!(seed_of(&signed, owner, wallet_id, "AAAA").is_err());
    }

    /// A seal for another key, another wallet, of another family's byte, cut
    /// short or in another base64 does not open.
    #[test]
    fn a_seal_that_is_not_this_setups_does_not_open() {
        use base64::Engine;
        let v = json(SEAL);
        let (wallet_id, sealed) = (s(&v, "wallet_id"), s(&v, "sealed"));
        let secret = seal_secret(&v);
        let bytes = base64::engine::general_purpose::STANDARD.decode(sealed).unwrap();
        assert_eq!(bytes.len(), 1233);

        assert!(open_sealed(&[Secret::new([1; 32])], wallet_id, sealed).is_err());
        assert!(open_sealed(std::slice::from_ref(&secret), "another-wallet", sealed).is_err());
        // any of the kept keys opens it; with none kept nothing is tried
        open_sealed(&[Secret::new([1; 32]), secret.clone()], wallet_id, sealed).unwrap();
        let e = open_sealed(&[], wallet_id, sealed).unwrap_err().to_string();
        assert!(e.contains("holds no one-time key"), "{e}");

        let mut other_family = bytes.clone();
        other_family[0] = 0x03;
        assert!(open_sealed(std::slice::from_ref(&secret), wallet_id, &base64(&other_family)).is_err());

        let mut changed = bytes.clone();
        changed[1232] ^= 1;
        assert!(open_sealed(std::slice::from_ref(&secret), wallet_id, &base64(&changed)).is_err());

        assert!(open_sealed(std::slice::from_ref(&secret), wallet_id, &base64(&bytes[..1232])).is_err());
        assert!(open_sealed(std::slice::from_ref(&secret), wallet_id, &format!("{sealed}\n")).is_err());
        assert!(open_sealed(std::slice::from_ref(&secret), wallet_id, &format!("{sealed}AAAA")).is_err());
        assert!(sealed.contains(['+', '/']), "the vector's seal has characters the url-safe alphabet spells otherwise");
        assert!(open_sealed(std::slice::from_ref(&secret), wallet_id, &sealed.replace('+', "-").replace('/', "_")).is_err());
    }

    /// The NEP-413 vector: the owner's test key's signature makes the
    /// vector's seed and key hash.
    #[test]
    fn the_nep413_vector_makes_its_seed() {
        let v = json(NEP413);
        let signed = OwnerSignature {
            signature: text::hex(s(&v, "signature_hex")).unwrap(),
            public_key: text::hex(s(&v, "owner_public_key_hex")).unwrap(),
        };
        let expected: [u8; 32] = text::hex(s(&v, "agent_seed")).unwrap();
        let seed =
            seed_of(&signed, s(&v, "owner"), s(&v, "wallet_id"), &base64(public_key(&key(&expected)))).unwrap();
        assert_eq!(*seed, expected);
        assert_eq!(hex::encode(agent_key_hash(&seed)), s(&v, "agent_key_hash"));
    }

    fn statement_answer(v: &Value) -> TeeKeyAnswer {
        let keystore: [u8; 32] = text::hex(s(v, "keystore_public_key")).unwrap();
        TeeKeyAnswer {
            tee_key_hash: s(v, "tee_hash").to_string(),
            standard: s(v, "standard").to_string(),
            root: s(v, "root").to_string(),
            scope: s(v, "scope").to_string(),
            keystore_public_key: format!("ed25519:{}", bs58::encode(keystore).into_string()),
            tee_key_signature: s(v, "signature").to_string(),
        }
    }

    /// The vector's statement is taken for its owner, wallet and DAO, and
    /// the hash it states is the TEE key's of keys.json.
    #[test]
    fn the_vector_statement_states_the_tee_key() {
        let v = json(STATEMENT);
        let answer = statement_answer(&v);
        let stated = stated_tee_key(&answer, s(&v, "dao"), "alice.near", s(&v, "wallet_id")).unwrap();
        assert_eq!(hex::encode(stated.tee_key_hash), s(&v, "tee_hash"));
        assert_eq!(stated.keystore_public_key, answer.keystore_public_key);
        assert_eq!(s(&v, "tee_hash"), json(KEYS)["tee"]["key_hash"].as_str().unwrap());
    }

    /// A statement for another wallet, owner or DAO, under a root or a
    /// standard this CLI does not accept, with another hash, or signed by
    /// another key is refused.
    #[test]
    fn a_statement_that_is_not_this_wallets_is_refused() {
        let v = json(STATEMENT);
        let (dao, wallet_id) = (s(&v, "dao"), s(&v, "wallet_id"));
        let answer = statement_answer(&v);
        let refused = |answer: &TeeKeyAnswer, dao: &str, owner: &str, wallet_id: &str| {
            stated_tee_key(answer, dao, owner, wallet_id).unwrap_err().to_string()
        };

        assert!(refused(&answer, dao, "alice.near", "another-wallet").contains("does not state"));
        assert!(refused(&answer, "dao.outlayer.testnet", "alice.near", wallet_id).contains("does not state"));
        assert!(refused(&answer, dao, "bob.near", wallet_id).contains("not for an owner scope of bob.near"));
        // an owner whose name the scope's owner starts with
        assert!(refused(&answer, dao, "alice", wallet_id).contains("not for an owner scope of alice"));

        let with = |change: &dyn Fn(&mut TeeKeyAnswer)| {
            let mut answer = answer.clone();
            change(&mut answer);
            refused(&answer, dao, "alice.near", wallet_id)
        };
        assert!(with(&|a| a.root = "ckd-bls12-381:1".to_string()).contains("root"));
        assert!(with(&|a| a.root = String::new()).contains("root"));
        assert!(with(&|a| a.standard = "wallet-two-key".to_string()).contains("standard"));
        assert!(with(&|a| a.scope = "owner:alice.near:2".to_string()).contains("does not state"));
        assert!(with(&|a| a.scope = "owner:alice.near:01".to_string()).contains("owner scope"));
        assert!(with(&|a| a.scope = "owner:alice.near:".to_string()).contains("owner scope"));
        assert!(with(&|a| a.tee_key_hash = "da".repeat(32)).contains("does not state"));
        assert!(with(&|a| a.tee_key_hash = "DA".repeat(32)).contains("hash of the TEE's key"));
        assert!(with(&|a| a.tee_key_signature = "00".repeat(64)).contains("does not state"));
        assert!(with(&|a| a.tee_key_signature = "00".repeat(63)).contains("signature"));
        assert!(with(&|a| a.keystore_public_key = format!("ed25519:{}", bs58::encode([9u8; 32]).into_string()))
            .contains("does not state"));
        assert!(with(&|a| a.keystore_public_key = "secp256k1:abc".to_string()).contains("keystore's key"));
    }

    fn pair(case: &Value) -> KeyHashPair {
        KeyHashPair::parse(s(case, "pair")).unwrap()
    }

    /// The `0s` address of the vector's pair on a build the CLI knows is
    /// taken; the same address for another pair, and an address on a build
    /// the CLI does not know, are not.
    #[test]
    fn a_0s_account_is_taken_only_as_the_address_of_the_pair_on_a_known_build() {
        let v = json(DETERMINISTIC);
        let cases = v["cases"].as_array().unwrap();
        let known: Vec<&Value> = cases
            .iter()
            .filter(|case| {
                WalletStandard::of_build(&text::hex(s(case, "code_hash_hex")).unwrap()) == Some(STANDARD)
            })
            .collect();
        assert!(known.len() >= 2, "the vector has addresses on the build this CLI knows");
        for case in &known {
            check_account(s(case, "account_id"), "alice.near", &pair(case)).unwrap();
        }
        let e = check_account(s(known[0], "account_id"), "alice.near", &pair(known[1])).unwrap_err().to_string();
        assert!(e.contains("not the `0s` address"), "{e}");

        for case in cases.iter().filter(|case| !known.contains(case)) {
            assert!(check_account(s(case, "account_id"), "alice.near", &pair(case)).is_err());
        }
    }

    #[test]
    fn a_named_account_is_taken_only_as_the_owners_or_under_it() {
        let v = json(DETERMINISTIC);
        let pair = pair(&v["cases"][0]);
        for account in ["alice.near", "trader.alice.near", "a.b.alice.near"] {
            check_account(account, "alice.near", &pair).unwrap();
        }
        for account in ["bob.near", "malice.near", "alice.near.evil.near", "near", "0sam.near"] {
            assert!(check_account(account, "alice.near", &pair).is_err(), "{account}");
        }
        // a name that is no account id is said to be none, and shown escaped
        for account in ["", "a", "Trader.alice.near", "trader.alice.near\n0s00", &"a".repeat(65)] {
            let e = check_account(account, "alice.near", &pair).unwrap_err().to_string();
            assert!(e.contains("is not a NEAR account id") && !e.contains('\n'), "{e}");
        }
    }

    /// The chain's answer about the account: a known build and exactly the
    /// pair.
    #[test]
    fn the_account_is_held_to_its_build_and_pair_on_chain() {
        let v = json(DETERMINISTIC);
        let case = &v["cases"][0];
        let pair = pair(case);
        let build = bs58::encode(text::hex::<32>(s(case, "code_hash_hex")).unwrap()).into_string();
        let text = s(case, "pair");

        check_on_chain("trader.alice.near", Some(&build), text, &pair).unwrap();

        let no_contract = check_on_chain("trader.alice.near", None, text, &pair).unwrap_err().to_string();
        assert!(no_contract.contains("runs no contract"), "{no_contract}");
        let unknown = bs58::encode([7u8; 32]).into_string();
        let e = check_on_chain("trader.alice.near", Some(&unknown), text, &pair).unwrap_err().to_string();
        assert!(e.contains("not a `wallet-two-key-ml-dsa-65` wallet contract"), "{e}");

        let swapped = format!("{}{}", &text[64..], &text[..64]);
        for on_chain in [swapped.as_str(), "", &text[..64], &text.to_uppercase()] {
            let e = check_on_chain("trader.alice.near", Some(&build), on_chain, &pair).unwrap_err().to_string();
            assert!(e.contains("another pair"), "{e}");
        }
    }

    /// A build the DAO lists now is taken; one it took off, and an account
    /// with no contract, are not.
    #[test]
    fn the_build_is_one_the_dao_approves_now() {
        let build = bs58::encode([0x64u8; 32]).into_string();
        let other = bs58::encode([0x65u8; 32]).into_string();
        check_build_approved("a.alice.near", Some(&build), &[other.clone(), build.clone()], "dao.outlayer.testnet").unwrap();
        for (code_hash, approved) in [(Some(build.as_str()), vec![other.clone()]), (Some(build.as_str()), vec![]), (None, vec![build.clone()])] {
            let e = check_build_approved("a.alice.near", code_hash, &approved, "dao.outlayer.testnet").unwrap_err().to_string();
            assert!(e.contains("dao.outlayer.testnet does not approve now"), "{e}");
        }
    }
}
