//! `outlayer wallet-contract`: the agent's key of a wallet contract, kept on
//! this machine, and the signatures made with it.
//!
//! A wallet contract moves funds only under two signatures, the agent's and
//! the TEE's. These commands hold the agent's side: they set the key up with
//! the wallet's owner, keep its seed, and sign with it. They send no key
//! anywhere, and they never ask for an operation, send one or relay one: the
//! agent talks to the API itself and brings what the API answered to `sign`.

mod collect;
mod sign;
mod store;

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use custody_core::{
    agent_request::AgentRequest,
    deterministic::deterministic_account,
    halves::{Half, KeyHashPair},
    keys::{key, key_hash, public_key},
    message::RequestMessage,
    seal,
};
use rand::RngCore;

use zeroize::Zeroize;

use crate::api::{ApiClient, ApiRefusal, WalletContractSetup};
use crate::config::{self, NetworkConfig};
use crate::near::NearClient;

use collect::STANDARD;
use store::{Secret, Slot, Store};

/// The site the owner finishes a setup on.
const APP_URL: &str = "https://app.outlayer.ai";

/// How often `setup` asks whether the owner has finished.
const SETUP_POLL: Duration = Duration::from_secs(5);

/// How long the API or the RPC has to answer one ask.
const ASK_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest a setup's link lives: `setup` waits no longer, whatever
/// `expires_at` the API answers.
const SETUP_LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// The answer to one ask of `whom`, or an error when none came in
/// [`ASK_TIMEOUT`]: no command of this group waits on a peer without end.
async fn in_time<T>(whom: &str, ask: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    match tokio::time::timeout(ASK_TIMEOUT, ask).await {
        Ok(answer) => answer,
        Err(_) => anyhow::bail!("{whom} did not answer in {} seconds", ASK_TIMEOUT.as_secs()),
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

fn base64(bytes: impl AsRef<[u8]>) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn now() -> Result<Duration> {
    SystemTime::now().duration_since(UNIX_EPOCH).context("This machine's clock is before 1970")
}

/// The wallet's API key: `OUTLAYER_WALLET_KEY`, or the one `outlayer login
/// --wallet-key` stored.
fn wallet_key(network: &NetworkConfig) -> Result<String> {
    if let Ok(key) = std::env::var("OUTLAYER_WALLET_KEY") {
        if !key.trim().is_empty() {
            return Ok(key.trim().to_string());
        }
    }
    config::load_credentials(network).ok().and_then(|creds| creds.wallet_key).context(
        "The wallet's API key is required: set OUTLAYER_WALLET_KEY, or run `outlayer login --wallet-key`",
    )
}

fn read_file(path: &str, what: &str) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("Could not read {what} from {path}"))
}

/// The wallet contract a command is about: the one named, or the one
/// `collect` wrote down.
fn account_of(dir: &Path, named: Option<String>) -> Result<String> {
    if let Some(account) = named {
        return Ok(account);
    }
    Ok(store::load_record(dir)?
        .context(
            "This machine has no wallet contract written down. Run `outlayer wallet-contract \
             collect --owner <account> --wallet-id <id>`, or name the wallet contract with --account",
        )?
        .account)
}

/// The store of the wallet a setup is for, when nothing on this machine
/// stands in its way: checked before anything is asked of the API, so a
/// setup the owner finishes can be collected here.
fn store_for_setup(network: &NetworkConfig, wallet_id: &str) -> Result<Store> {
    let store = Store::of(&network.network_id, wallet_id)?;
    store::check_no_other_wallet(&store.dir()?, wallet_id)?;
    Ok(store)
}

// ── setup ──────────────────────────────────────────────────────────────

/// The link the owner opens, in its fragment (which a browser sends to no
/// server): `to`, the hash of the agent's one-time key, which the owner's
/// page seals to and no other; then the setup's token. The token is the
/// API's, so it is held to its form before it is put beside `to`: a token
/// that carried a `&to=…` or a line break would write another key, or
/// another link, into what the owner is given.
fn setup_link(token: &str, recipient: &[u8; seal::RECIPIENT_KEY_LEN]) -> Result<String> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        anyhow::bail!(
            "The API answered the setup with a token that is not 64 characters of lowercase hex. \
             No link was made; open the setup again"
        );
    }
    Ok(format!("{APP_URL}/wallet/custody#to={}&setup={token}", hex::encode(seal::recipient_key_hash(recipient))))
}

/// When a setup ends, from the API's `expires_at` (RFC 3339), and how long
/// `setup` waits for the owner from `now`: until then, and no longer than
/// [`SETUP_LIFETIME`].
fn setup_end(expires_at: &str, now: Duration) -> Result<(chrono::DateTime<chrono::FixedOffset>, Duration)> {
    let end = chrono::DateTime::parse_from_rfc3339(expires_at)
        .ok()
        .context("The API answered the setup with an `expires_at` that is not a time. No link was made; open the setup again")?;
    let left = u64::try_from(end.timestamp().saturating_sub(now.as_secs() as i64)).unwrap_or(0);
    Ok((end, Duration::from_secs(left).min(SETUP_LIFETIME)))
}

/// `outlayer wallet-contract setup --owner <account> --wallet-id <id>`
pub async fn setup(network: &NetworkConfig, owner: &str, wallet_id: &str, no_wait: bool) -> Result<()> {
    let store = store_for_setup(network, wallet_id)?;
    let wallet_key = wallet_key(network)?;
    let api = ApiClient::new(network);

    // The slot this setup's key ends in is read first: one that holds another
    // wallet's setup is refused here, before the API is asked for anything.
    store.get(Slot::SetupKey)?;
    // Stored before it is posted: a setup whose one-time key this machine
    // does not hold can never be collected. Kept apart from the key of the
    // setup the API has now until the API answers that it took this one.
    let secret = Secret::new(random());
    store.set(Slot::PendingSetupKey, &secret)?;
    let recipient = seal::recipient_key(&secret);

    let opened = in_time("The API", api.open_wallet_contract_setup(&wallet_key, &base64(recipient))).await?;
    // Nothing of the answer is printed before it is held to its form.
    let link = setup_link(&opened.token, &recipient)?;
    let (end, left) = setup_end(&opened.expires_at, now()?)?;
    store.set(Slot::SetupKey, &secret)?;
    store.delete(Slot::PendingSetupKey)?;

    println!("{link}");
    eprintln!("Give this link to {owner}, the wallet's owner. It is valid until {}.", end.to_rfc3339());
    if no_wait {
        eprintln!(
            "When the owner has finished: outlayer wallet-contract collect --owner {owner} --wallet-id {wallet_id}"
        );
        return Ok(());
    }

    eprintln!("Waiting for the owner…");
    let waited = wait_for_owner(
        tokio::time::Instant::now() + left,
        || in_time("The API", api.get_wallet_contract_setup(&wallet_key)),
        |failure| eprintln!("Asking again: {failure}"),
    )
    .await?;
    match waited {
        Waited::Finished(setup) => take(network, &store, &api, &wallet_key, owner, setup).await,
        Waited::Ended { last_failure } => anyhow::bail!(
            "The setup's link ended before the owner was seen to finish{}. Run `outlayer wallet-contract \
             collect --owner {owner} --wallet-id {wallet_id}` to look once more, or `setup` for a new link",
            match last_failure {
                Some(failure) => format!("; the last ask of the API failed: {failure}"),
                None => String::new(),
            }
        ),
    }
}

/// How a wait for the owner ended.
#[derive(Debug)]
enum Waited {
    Finished(WalletContractSetup),
    /// The deadline came. `last_failure` is why the last ask got no answer,
    /// when it got none.
    Ended { last_failure: Option<String> },
}

/// Ask `read` every [`SETUP_POLL`] until it answers a finished setup, the API
/// refuses the request (the refusal), or `deadline` is reached. A failure to
/// ask is not an answer, and the next ask may reach: it is passed to `note`
/// when it is another than the one before, and the last one is returned with
/// the deadline.
async fn wait_for_owner<F, Fut>(
    deadline: tokio::time::Instant,
    mut read: F,
    mut note: impl FnMut(&str),
) -> Result<Waited>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<WalletContractSetup>>,
{
    let mut last_failure: Option<String> = None;
    loop {
        match read().await {
            Ok(setup) if setup.done => return Ok(Waited::Finished(setup)),
            Ok(_) => last_failure = None,
            Err(e) if e.downcast_ref::<ApiRefusal>().is_some_and(ApiRefusal::is_of_the_request) => return Err(e),
            Err(e) => {
                let failure = format!("{e:#}").escape_debug().to_string();
                if last_failure.as_deref() != Some(failure.as_str()) {
                    note(&failure);
                }
                last_failure = Some(failure);
            }
        }
        if tokio::time::Instant::now() + SETUP_POLL > deadline {
            return Ok(Waited::Ended { last_failure });
        }
        tokio::time::sleep(SETUP_POLL).await;
    }
}

// ── collect ────────────────────────────────────────────────────────────

/// `outlayer wallet-contract collect --owner <account> --wallet-id <id>`
pub async fn collect(network: &NetworkConfig, owner: &str, wallet_id: &str) -> Result<()> {
    let store = store_for_setup(network, wallet_id)?;
    let wallet_key = wallet_key(network)?;
    let api = ApiClient::new(network);
    let setup = in_time("The API", api.get_wallet_contract_setup(&wallet_key)).await?;
    if !setup.done {
        anyhow::bail!("The owner has not finished the setup yet. Nothing was taken");
    }
    take(network, &store, &api, &wallet_key, owner, setup).await
}

/// The one-time keys this machine holds for the wallet: the key of its setup,
/// and the key of a setup whose opening the API was not heard to answer.
fn one_time_keys(store: &Store) -> Result<Vec<Secret>> {
    let mut keys = Vec::new();
    for slot in [Slot::SetupKey, Slot::PendingSetupKey] {
        keys.extend(store.get(slot)?);
    }
    Ok(keys)
}

fn destroy_one_time_keys(store: &Store) -> Result<()> {
    for slot in [Slot::SetupKey, Slot::PendingSetupKey] {
        store.delete(slot).context(
            "The agent's key is stored. The setup's one-time key could not be removed from this \
             machine; run `outlayer wallet-contract collect` again",
        )?;
    }
    Ok(())
}

/// A setup whose sealed key the API no longer holds: collected here before,
/// when this machine holds the wallet's record and the seed of the key the
/// record names. Then what is left of the one-time key is destroyed. In every
/// other case the key is not on this machine and no sealed copy is left.
fn already_collected(store: &Store) -> Result<()> {
    let record = store::load_record(&store.dir()?)?.filter(|record| record.wallet_id == store.wallet_id());
    let seed = store.get(Slot::AgentSeed)?;
    match (record, seed) {
        (Some(record), Some(seed)) if hex::encode(collect::agent_key_hash(&seed)) == record.agent_key_hash => {
            destroy_one_time_keys(store)?;
            eprintln!(
                "The setup was collected here already: the agent's key of {} is stored in {}.",
                record.account,
                store.place()?
            );
            Ok(())
        }
        _ => anyhow::bail!(
            "The setup was collected and its sealed key is gone, and this machine does not hold the \
             agent's key. If the seed is kept elsewhere, use it (OUTLAYER_AGENT_SEED); if it is lost, \
             run `outlayer wallet-contract setup` and have the owner finish a new one"
        ),
    }
}

/// Keep `seed` as the agent's key: store it and read it back, write the
/// record down, and only then have the API drop its sealed copy (`dropped`)
/// and destroy the one-time key. A step that fails leaves every later one
/// undone, so the sealed copy outlives a seed that was not stored, and
/// running `collect` again goes on from there. Another key already kept for
/// the wallet is not replaced: removing one is said in words (`forget`).
async fn keep(
    store: &Store,
    seed: &Secret,
    record: &store::Record,
    dropped: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    if store.get(Slot::AgentSeed)?.is_some_and(|kept| *kept != **seed) {
        anyhow::bail!(
            "This machine already holds another agent key of the wallet {:?}: the owner signed this \
             setup with another key than the setup before. Nothing was taken, and the setup stays \
             open to `collect`. If the stored key is no longer used, remove it with `outlayer \
             wallet-contract forget`, then run `outlayer wallet-contract collect` again",
            store.wallet_id()
        );
    }
    store.set(Slot::AgentSeed, seed)?;
    store::save_record(&store.dir()?, record)?;
    dropped.await.context(
        "The agent's key is stored, and the API was not told to drop its sealed copy. Run \
         `outlayer wallet-contract collect` again",
    )?;
    destroy_one_time_keys(store)
}

/// Take the agent's key from a finished setup: verify everything the setup
/// says, then [`keep`] the seed.
async fn take(
    network: &NetworkConfig,
    store: &Store,
    api: &ApiClient,
    wallet_key: &str,
    owner: &str,
    setup: WalletContractSetup,
) -> Result<()> {
    // The wallet is the one the user named: the API's word for it is only compared.
    let wallet_id = store.wallet_id();
    if setup.wallet_id != wallet_id {
        anyhow::bail!(
            "The API answered with the setup of the wallet {:?}, not of {wallet_id:?}. Nothing was taken",
            setup.wallet_id
        );
    }
    let (Some(account), Some(agent_public_key)) = (&setup.account_id, &setup.agent_public_key) else {
        anyhow::bail!("The finished setup names no account or no agent key. Nothing was taken");
    };
    let Some(sealed) = &setup.sealed_agent_key else {
        return already_collected(store);
    };
    let near = NearClient::new(network);

    // The owner's signature, over the message built here for `owner`, by a
    // key the chain shows as the owner's own. The signature is the seed's
    // only source: it is wiped once the seed is made.
    let mut signed = collect::open_sealed(&one_time_keys(store)?, wallet_id, sealed)?;
    let seed = collect::seed_of(&signed, owner, wallet_id, agent_public_key);
    signed.signature.zeroize();
    let seed = seed?;
    let owner_key = format!("ed25519:{}", bs58::encode(signed.public_key).into_string());
    let is_owners = in_time("The NEAR RPC", near.view_access_key_list(owner))
        .await
        .with_context(|| format!("Could not read the access keys of {owner}. Nothing was taken"))?
        .iter()
        .any(|entry| entry.public_key == owner_key && matches!(entry.permission, crate::near::AccessKeyPerm::FullAccess));
    if !is_owners {
        anyhow::bail!(
            "The owner's signature in the setup was made with {owner_key}, which is not a \
             full-access key of {owner}. Nothing was taken"
        );
    }

    // The TEE's key, stated by a keystore the DAO approves.
    let dao = network.keystore_dao_id.as_str();
    let answer: collect::TeeKeyAnswer = in_time("The API", api.get_wallet_contract_key(wallet_key)).await?;
    let stated = collect::stated_tee_key(&answer, dao, owner, wallet_id)?;
    let approved: bool = in_time(
        "The NEAR RPC",
        near.view_call_on(dao, "is_keystore_approved", serde_json::json!({ "public_key": stated.keystore_public_key })),
    )
    .await
    .with_context(|| format!("Could not ask {dao} about the keystore. Nothing was taken"))?;
    if !approved {
        anyhow::bail!(
            "{} is not a keystore {dao} approved: the TEE's key it states is not used. Nothing was taken",
            stated.keystore_public_key
        );
    }

    // The account: one this owner's setup can make, running a known build
    // and holding exactly this pair.
    let pair = KeyHashPair { agent: collect::agent_key_hash(&seed), tee: stated.tee_key_hash };
    collect::check_account(account, owner, &pair)?;
    let info = in_time("The NEAR RPC", near.view_account_info(account))
        .await
        .with_context(|| format!("Could not read {account} from the chain. Nothing was taken"))?;
    let pair_on_chain: String = match info.effective_code_hash() {
        Some(_) => in_time("The NEAR RPC", near.view_call_on(account, "w_public_key", serde_json::json!({})))
            .await
            .with_context(|| {
                format!("{account} did not answer `w_public_key`: it runs no wallet contract. Nothing was taken")
            })?,
        None => String::new(),
    };
    collect::check_on_chain(account, info.effective_code_hash(), &pair_on_chain, &pair)?;
    // A build the DAO took off its list is one no keystore signs for.
    let approved_builds: Vec<String> = in_time(
        "The NEAR RPC",
        near.view_call_on(dao, "get_approved_wallet_contracts", serde_json::json!({})),
    )
    .await
    .with_context(|| format!("Could not ask {dao} for the wallet contract builds it approves. Nothing was taken"))?;
    collect::check_build_approved(account, info.effective_code_hash(), &approved_builds, dao)?;

    let record = store::Record {
        account: account.clone(),
        wallet_id: wallet_id.to_string(),
        owner: owner.to_string(),
        agent_key_hash: hex::encode(pair.agent),
        tee_key_hash: hex::encode(pair.tee),
    };
    keep(store, &seed, &record, async {
        in_time("The API", api.mark_wallet_contract_setup_collected(wallet_key)).await.map(|_| ())
    })
    .await?;

    println!("wallet_contract: {account}");
    println!("standard:        {STANDARD}");
    println!("agent_key_hash:  {}", hex::encode(pair.agent));
    println!("tee_key_hash:    {}", hex::encode(pair.tee));
    eprintln!("The agent's key is stored in {}.", store.place()?);
    Ok(())
}

// ── key, address ───────────────────────────────────────────────────────

/// `outlayer wallet-contract key`
pub fn key_info(network: &NetworkConfig) -> Result<()> {
    let seed = store::agent_seed(&network.network_id)?;
    let public = public_key(&key(&seed));
    println!("standard:   {STANDARD}");
    println!("key_hash:   {}", hex::encode(key_hash(&public)));
    println!("public_key: {}", base64(public));
    Ok(())
}

/// The `0s` addresses of a fresh wallet contract of `pair`, one per build
/// this CLI knows, each with its build's code hash in base58.
fn addresses(pair: &KeyHashPair) -> Vec<(String, String)> {
    STANDARD
        .builds()
        .map(|build| (deterministic_account(build, pair), bs58::encode(build).into_string()))
        .collect()
}

/// `outlayer wallet-contract address`
pub fn address(network: &NetworkConfig) -> Result<()> {
    let dir = store::network_dir(&network.network_id)?;
    let record = store::load_record(&dir)?.context(
        "This machine has no wallet contract written down: the address is made of the agent's key \
         and the TEE's, and the TEE's is known once `outlayer wallet-contract collect` has run",
    )?;
    let seed = store::agent_seed(&network.network_id)?;
    let tee = custody_core::text::hex::<32>(&record.tee_key_hash)
        .with_context(|| format!("The record in {} holds no TEE key hash", dir.display()))?;
    let pair = KeyHashPair { agent: collect::agent_key_hash(&seed), tee };
    for (account, build) in addresses(&pair) {
        println!("{account}  (build {build})");
    }
    Ok(())
}

// ── sign ───────────────────────────────────────────────────────────────

/// `outlayer wallet-contract sign --message <file> --op <file> --tee-half <file>`
pub async fn sign(
    network: &NetworkConfig,
    message: &str,
    op: &str,
    tee_half: &str,
    account: Option<String>,
) -> Result<()> {
    let net = network.network_id.as_str();
    let dir = store::network_dir(net)?;
    let account = account_of(&dir, account)?;
    let seed = store::agent_seed(net)?;
    let files = SignFiles { message, op, tee_half };
    let (half, signed) = signed_half(network, &dir, &seed, &account, &files, now()?).await?;
    eprintln!("{signed}");
    println!("{}", half.to_json());
    Ok(())
}

/// The files `sign` reads.
struct SignFiles<'a> {
    message: &'a str,
    op: &'a str,
    tee_half: &'a str,
}

/// The agent's half for what `files` hold, and the request it is over as a
/// person reads it. `dir` is where the signed requests are written down.
async fn signed_half(
    network: &NetworkConfig,
    dir: &Path,
    seed: &Secret,
    account: &str,
    files: &SignFiles<'_>,
    now: Duration,
) -> Result<(Half, String)> {
    let SignFiles { message, op, tee_half } = *files;
    let asked = sign::Asked::parse(&read_file(op, "the operation")?)?;
    let msg: RequestMessage = serde_json::from_str(&read_file(message, "the request")?)
        .map_err(|e| anyhow::anyhow!("{message} is not a wallet contract's request (`message` of the API's answer): {e}"))?;
    let tee_half = sign::parse_half(&read_file(tee_half, "the TEE's half")?).with_context(|| {
        format!("{tee_half} is not a half (`tee_half` of the API's answer): `{{\"public_key\":…,\"signature\":…}}` in base64")
    })?;

    // The pair is the chain's, never the API's or a file's.
    let near = NearClient::new(network);
    let pair_text: String = in_time("The NEAR RPC", near.view_call_on(account, "w_public_key", serde_json::json!({})))
        .await
        .with_context(|| format!("Could not read the pair of {account} from the chain. Not signed"))?;
    let pair = KeyHashPair::parse(&pair_text)
        .with_context(|| format!("{account} does not answer `w_public_key` with a pair of key hashes. Not signed"))?;
    // The enclave's key is the one checked at setup: a pair that holds another
    // is no wallet contract of this wallet, whatever the account answers now.
    if let Some(record) = store::load_record(dir)? {
        let checked = custody_core::text::hex::<32>(&record.tee_key_hash)
            .with_context(|| format!("The record in {} holds no TEE key hash", dir.display()))?;
        if pair.tee != checked {
            anyhow::bail!(
                "{account} holds the enclave key {}, not {} checked at setup. Not signed",
                hex::encode(pair.tee),
                record.tee_key_hash
            );
        }
    }

    let signing =
        sign::Signing { chain_id: &network.network_id, account, pair, now_ns: now.as_nanos() as u64 };
    // Hedged: fresh randomness in every signature.
    let half = sign::agent_half(&signing, &key(seed), &asked, &msg, &tee_half, &random())?;
    // Written down before the half leaves: one request per operation id.
    store::record_signed(dir, account, &asked.id, &msg.hash())?;
    Ok((half, format!("Signed for the operation `{}`:\n{}", asked.id, sign::describe(&msg))))
}

// ── sign-request ───────────────────────────────────────────────────────

/// The headers of `request`, signed by `agent` with `rnd` as the signature's
/// randomness.
fn signed_headers(
    agent: &custody_core::keys::Key,
    request: &AgentRequest<'_>,
    rnd: &[u8; 32],
) -> Result<serde_json::Value> {
    let AgentRequest { wallet_contract, method, path, timestamp, nonce, .. } = *request;
    if method != method.to_ascii_uppercase() || method.is_empty() {
        anyhow::bail!("--method is the HTTP method in capitals: GET, POST");
    }
    if !path.starts_with('/') || path.contains('?') {
        anyhow::bail!("--path is the route's path exactly, with no query: /wallet/contract/v1/operations");
    }
    let signature = request.sign(agent, rnd);
    Ok(serde_json::json!({
        "x-agent-account": wallet_contract,
        "x-agent-timestamp": timestamp.to_string(),
        "x-agent-nonce": hex::encode(nonce),
        "x-agent-signature": base64(signature),
    }))
}

/// `outlayer wallet-contract sign-request --method … --path … [--body <file>]`
pub fn sign_request(
    network: &NetworkConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
    account: Option<String>,
) -> Result<()> {
    let net = network.network_id.as_str();
    let account = account_of(&store::network_dir(net)?, account)?;
    // Byte for byte: the signature covers the body as it is sent.
    let body = match body {
        Some(file) => std::fs::read(file).with_context(|| format!("Could not read the body from {file}"))?,
        None => Vec::new(),
    };
    let seed = store::agent_seed(net)?;
    let agent = key(&seed);
    let request = AgentRequest {
        wallet_contract: &account,
        method,
        path,
        body: &body,
        timestamp: now()?.as_secs(),
        nonce: random(),
    };
    // Hedged: fresh randomness in every signature.
    let headers = signed_headers(&agent, &request, &random())?;
    println!("{}", serde_json::to_string_pretty(&headers)?);
    Ok(())
}

// ── forget ─────────────────────────────────────────────────────────────

/// `outlayer wallet-contract forget [--wallet-id <id>] [--setup-key]`
///
/// Removes the agent's seed and the record of its wallet contract. The
/// one-time key of a setup is another thing: a setup the owner has finished
/// can still be collected with it, so it stays unless `setup_key` says to
/// remove it too.
pub fn forget(network: &NetworkConfig, wallet_id: Option<&str>, setup_key: bool) -> Result<()> {
    let net = network.network_id.as_str();
    let dir = store::network_dir(net)?;
    let record = store::load_record(&dir)?;
    let wallet_id = match (wallet_id, &record) {
        (Some(wallet_id), _) => wallet_id,
        (None, Some(record)) => record.wallet_id.as_str(),
        (None, None) => anyhow::bail!(
            "This machine has no wallet contract written down on {net}. To remove what a setup that \
             was not collected left here, name its wallet: outlayer wallet-contract forget --wallet-id <id>"
        ),
    };
    let store = Store::of(net, wallet_id)?;
    let one_time_key_kept = forget_wallet(&store, setup_key)?;
    eprintln!(
        "The agent's key of the wallet {wallet_id:?} on {net} is removed from this machine. The owner can \
         make it again with a new setup: it comes from the owner's signature."
    );
    if setup_key {
        eprintln!("The one-time key of its setup is removed: a setup opened with it cannot be collected.");
    } else if one_time_key_kept {
        eprintln!(
            "The one-time key of its setup is kept: `outlayer wallet-contract collect` still takes the \
             key of a setup the owner finishes. Remove it too with --setup-key."
        );
    }
    Ok(())
}

/// Remove the seed of `store`'s wallet and the record of its wallet contract
/// (the record of another wallet stays), and with `setup_key` the one-time
/// keys of its setup. Whether a one-time key is still kept.
fn forget_wallet(store: &Store, setup_key: bool) -> Result<bool> {
    store.delete(Slot::AgentSeed)?;
    let dir = store.dir()?;
    if store::load_record(&dir)?.is_some_and(|record| record.wallet_id == store.wallet_id()) {
        store::delete_record(&dir)?;
    }
    if setup_key {
        for slot in [Slot::SetupKey, Slot::PendingSetupKey] {
            store.delete(slot)?;
        }
    }
    Ok(!one_time_keys(store)?.is_empty())
}

#[cfg(test)]
mod tests {
    use custody_core::agent_request::SignedAgentRequest;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;

    const AGENT_REQUEST: &str = include_str!("vectors/agent_request.json");
    const KEYS: &str = include_str!("vectors/keys.json");
    const DETERMINISTIC: &str = include_str!("vectors/deterministic.json");

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn hex32(text: &str) -> [u8; 32] {
        custody_core::text::hex(text).unwrap()
    }

    #[test]
    fn the_request_vector_is_custody_cores() {
        assert_eq!(
            hex::encode(Sha256::digest(AGENT_REQUEST)),
            "edfc21795c82901fdfe0e5ea4d864956be39ef6b5f4f39d13204096475d74327"
        );
    }

    /// With the vector's timestamp, nonce and randomness the headers carry
    /// the vector's signature; with fresh randomness another one, and both
    /// are the agent's to a verifier.
    #[test]
    fn the_headers_are_the_vectors_and_verify() {
        let v = json(AGENT_REQUEST);
        let agent = key(&hex32(v["agent_seed"].as_str().unwrap()));
        let agent_public = public_key(&agent);
        assert_eq!(base64(agent_public), v["agent_public_key"].as_str().unwrap());
        let agent_hash = key_hash(&agent_public);

        for case in v["cases"].as_array().unwrap() {
            let s = |field: &str| case[field].as_str().unwrap();
            let timestamp = case["timestamp"].as_u64().unwrap();
            let nonce: [u8; 16] = custody_core::text::hex(s("nonce")).unwrap();
            let request = AgentRequest {
                wallet_contract: s("wallet_contract"),
                method: s("method"),
                path: s("path"),
                body: s("body").as_bytes(),
                timestamp,
                nonce,
            };
            assert_eq!(hex::encode(request.signed_bytes()), s("signed_bytes"));
            let headers = |rnd: &[u8; 32]| signed_headers(&agent, &request, rnd).unwrap();

            let deterministic = headers(&custody_core::halves::DETERMINISTIC);
            assert_eq!(deterministic["x-agent-signature"], case["signature"]);
            assert_eq!(deterministic["x-agent-account"], case["wallet_contract"]);
            assert_eq!(deterministic["x-agent-timestamp"], timestamp.to_string());
            assert_eq!(deterministic["x-agent-nonce"], case["nonce"]);

            let hedged = headers(&[9; 32]);
            assert_ne!(hedged["x-agent-signature"], deterministic["x-agent-signature"]);
            for headers in [deterministic, hedged] {
                let signature = headers["x-agent-signature"].as_str().unwrap();
                assert_eq!(signature.len(), 4412);
                let signed = SignedAgentRequest {
                    method: s("method").to_string(),
                    path: s("path").to_string(),
                    body: s("body").to_string(),
                    timestamp: headers["x-agent-timestamp"].as_str().unwrap().parse().unwrap(),
                    nonce: headers["x-agent-nonce"].as_str().unwrap().to_string(),
                    signature: signature.to_string(),
                };
                signed
                    .verified(headers["x-agent-account"].as_str().unwrap(), &agent_hash, &agent_public, timestamp)
                    .unwrap();
                // as another wallet contract, or with another body, it is not the agent's
                assert!(signed.verified("other.alice.near", &agent_hash, &agent_public, timestamp).is_err());
                let mut other = signed.clone();
                other.body.push(' ');
                assert!(other.verified(s("wallet_contract"), &agent_hash, &agent_public, timestamp).is_err());
            }
        }
    }

    #[test]
    fn a_method_in_small_letters_or_a_path_with_a_host_is_refused() {
        let agent = key(&[1; 32]);
        let headers = |method: &str, path: &str| {
            let request = AgentRequest {
                wallet_contract: "trader.alice.near",
                method,
                path,
                body: b"",
                timestamp: 1,
                nonce: [0; 16],
            };
            signed_headers(&agent, &request, &[0; 32])
        };
        assert!(headers("post", "/wallet/contract/v1/operations").is_err());
        assert!(headers("", "/wallet/contract/v1/operations").is_err());
        assert!(headers("GET", "https://api.outlayer.ai/wallet/contract/v1/operations").is_err());
        assert!(headers("GET", "/wallet/contract/v1/operations?limit=1").is_err());
        headers("GET", "/wallet/contract/v1/operations").unwrap();
    }

    /// keys.json: the seeds make the keys whose hashes the vector names.
    #[test]
    fn the_key_and_its_hash_are_the_vectors() {
        let v = json(KEYS);
        for role in ["agent", "tee"] {
            let public = public_key(&key(&hex32(v[role]["seed"].as_str().unwrap())));
            assert_eq!(hex::encode(Sha256::digest(public)), v[role]["public_key_sha256"].as_str().unwrap());
            assert_eq!(hex::encode(key_hash(&public)), v[role]["key_hash"].as_str().unwrap());
        }
    }

    /// deterministic.json: the addresses of the vector's pairs on the build
    /// this CLI knows are the vector's.
    #[test]
    fn the_addresses_are_the_vectors() {
        let v = json(DETERMINISTIC);
        let mut held = 0;
        for case in v["cases"].as_array().unwrap() {
            let build = hex32(case["code_hash_hex"].as_str().unwrap());
            let pair = KeyHashPair::parse(case["pair"].as_str().unwrap()).unwrap();
            let listed = addresses(&pair);
            match listed.iter().find(|(_, listed_build)| *listed_build == bs58::encode(build).into_string()) {
                Some((account, _)) => {
                    assert_eq!(account, case["account_id"].as_str().unwrap());
                    held += 1;
                }
                None => assert!(listed.iter().all(|(account, _)| account != case["account_id"].as_str().unwrap())),
            }
        }
        assert!(held >= 2);
    }

    fn setup(done: bool) -> WalletContractSetup {
        WalletContractSetup {
            wallet_id: "7c9e6679-7425-40de-944b-e07fc1f90ae7".to_string(),
            done,
            collected: false,
            account_id: None,
            agent_public_key: None,
            sealed_agent_key: None,
        }
    }

    fn refusal(status: u16) -> anyhow::Error {
        ApiRefusal { status, path: "/wallet/v1/contract/setup".to_string(), body: String::new() }.into()
    }

    fn ended(waited: Waited) -> Option<String> {
        match waited {
            Waited::Ended { last_failure } => last_failure,
            Waited::Finished(_) => panic!("the setup was taken as finished"),
        }
    }

    /// The poll asks every five seconds and leaves at its deadline with
    /// nothing, having asked no later than the deadline.
    #[tokio::test(start_paused = true)]
    async fn the_poll_leaves_at_its_deadline() {
        let started = tokio::time::Instant::now();
        let asked = std::cell::Cell::new(0u32);
        let waited = wait_for_owner(
            started + Duration::from_secs(22),
            || {
                asked.set(asked.get() + 1);
                async { Ok(setup(false)) }
            },
            |failure| panic!("no ask failed: {failure}"),
        )
        .await
        .unwrap();
        assert_eq!(ended(waited), None);
        // at 0, 5, 10, 15 and 20 seconds; the ask at 25 would be past the deadline
        assert_eq!(asked.get(), 5);
        assert_eq!(started.elapsed(), Duration::from_secs(20));
    }

    /// A deadline already passed still asks once: the owner may have finished.
    #[tokio::test(start_paused = true)]
    async fn a_passed_deadline_asks_once() {
        let asked = std::cell::Cell::new(0u32);
        let waited = wait_for_owner(
            tokio::time::Instant::now(),
            || {
                asked.set(asked.get() + 1);
                async { Ok(setup(false)) }
            },
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(ended(waited), None);
        assert_eq!(asked.get(), 1);
    }

    /// The poll returns the setup the moment it is finished, leaves on a
    /// refusal of the request, and asks again after a failure that is not one.
    #[tokio::test(start_paused = true)]
    async fn the_poll_returns_a_finished_setup_and_leaves_on_a_refusal() {
        let deadline = || tokio::time::Instant::now() + Duration::from_secs(3600);

        let asked = std::cell::Cell::new(0u32);
        let noted = std::cell::RefCell::new(Vec::new());
        let waited = wait_for_owner(
            deadline(),
            || {
                asked.set(asked.get() + 1);
                let n = asked.get();
                async move {
                    match n {
                        1 => Ok(setup(false)),
                        2 | 3 => Err(refusal(503)),
                        4 => Err(anyhow::anyhow!("connection reset")),
                        _ => Ok(setup(true)),
                    }
                }
            },
            |failure| noted.borrow_mut().push(failure.to_string()),
        )
        .await
        .unwrap();
        assert!(matches!(waited, Waited::Finished(setup) if setup.done));
        assert_eq!(asked.get(), 5);
        // a failure is said once while it lasts, and again when it is another
        let noted = noted.into_inner();
        assert_eq!(noted.len(), 2, "{noted:?}");
        assert!(noted[0].contains("answered 503") && noted[1].contains("connection reset"), "{noted:?}");

        for status in [401, 404, 409] {
            let asked = std::cell::Cell::new(0u32);
            let e = wait_for_owner(
                deadline(),
                || {
                    asked.set(asked.get() + 1);
                    async move { Err(refusal(status)) }
                },
                |_| {},
            )
            .await
            .unwrap_err();
            assert_eq!(e.downcast_ref::<ApiRefusal>().unwrap().status, status);
            assert_eq!(asked.get(), 1);
        }
    }

    /// An API that keeps failing is not waited on in silence: the wait ends
    /// at its deadline with the failure of its last ask, and a failure an
    /// answer followed is not the last one.
    #[tokio::test(start_paused = true)]
    async fn the_poll_ends_with_the_failure_of_its_last_ask() {
        let wait = |answers: fn(u32) -> Result<WalletContractSetup>| async move {
            let asked = std::cell::Cell::new(0u32);
            let waited = wait_for_owner(
                tokio::time::Instant::now() + Duration::from_secs(12),
                || {
                    asked.set(asked.get() + 1);
                    let n = asked.get();
                    async move { answers(n) }
                },
                |_| {},
            )
            .await
            .unwrap();
            ended(waited)
        };
        let failure = wait(|_| Err(refusal(500))).await.unwrap();
        assert!(failure.contains("answered 500"), "{failure}");
        assert_eq!(wait(|n| if n < 3 { Err(refusal(500)) } else { Ok(setup(false)) }).await, None);
        // a failure's text is the peer's: a line break in it is shown, not obeyed
        let failure = wait(|_| Err(anyhow::anyhow!("a\nb"))).await.unwrap();
        assert_eq!(failure, "a\\nb");
    }

    /// One ask that gets no answer is an error after half a minute, not a wait
    /// without end.
    #[tokio::test(start_paused = true)]
    async fn an_ask_that_is_not_answered_is_an_error() {
        let started = tokio::time::Instant::now();
        let e = in_time("The API", std::future::pending::<Result<()>>()).await.unwrap_err().to_string();
        assert_eq!(e, "The API did not answer in 30 seconds");
        assert_eq!(started.elapsed(), ASK_TIMEOUT);
        assert_eq!(in_time("The API", async { Ok(7) }).await.unwrap(), 7);
    }

    /// The link carries `to` first and the token after it, and a token that
    /// is not the API's 64 characters of hex makes no link: it could carry a
    /// second `to`, or a second link on a line of its own.
    #[test]
    fn the_link_is_made_only_of_a_token_in_its_form() {
        let recipient = seal::recipient_key(&[7; 32]);
        let to = hex::encode(seal::recipient_key_hash(&recipient));
        let token = "ab".repeat(32);
        assert_eq!(
            setup_link(&token, &recipient).unwrap(),
            format!("https://app.outlayer.ai/wallet/custody#to={to}&setup={token}")
        );
        let with_to = format!("{token}&to={}", "cd".repeat(32));
        let with_line = format!("{token}\nhttps://app-outlayer.example/wallet/custody#to=x");
        for not_a_token in ["", "ab", with_to.as_str(), with_line.as_str(), &"AB".repeat(32), &"ab".repeat(33), &"zz".repeat(32)] {
            let e = setup_link(not_a_token, &recipient).unwrap_err().to_string();
            assert!(e.contains("No link was made"), "{not_a_token:?}: {e}");
            assert!(!e.contains("app-outlayer.example") && !e.contains("&to="), "the token is not repeated: {e}");
        }
    }

    /// The wait is until the setup ends and never longer than a day; an
    /// `expires_at` that is not a time makes no link.
    #[test]
    fn the_wait_is_until_the_setup_ends_and_no_longer_than_a_day() {
        let now = Duration::from_secs(1_800_000_000);
        let (end, left) = setup_end("2027-01-15T08:01:40Z", now).unwrap();
        assert_eq!((end.timestamp(), left), (1_800_000_100, Duration::from_secs(100)));
        assert_eq!(setup_end("2027-01-15T08:00:00+00:00", now).unwrap().1, Duration::ZERO);
        assert_eq!(setup_end("2020-01-01T00:00:00Z", now).unwrap().1, Duration::ZERO);
        for far in ["9999-12-31T23:59:59Z", "2027-02-15T08:00:00Z"] {
            assert_eq!(setup_end(far, now).unwrap().1, SETUP_LIFETIME);
        }
        for not_a_time in ["", "tomorrow", "1800000100", "2027-01-15", "2027-01-15T08:01:40Z\nnext"] {
            let e = setup_end(not_a_time, now).unwrap_err().to_string();
            assert!(e.contains("not a time") && !e.contains("next"), "{e}");
        }
    }

    const WALLET: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

    fn record_of(seed: &Secret) -> store::Record {
        store::Record {
            account: "trader.alice.testnet".to_string(),
            wallet_id: WALLET.to_string(),
            owner: "alice.testnet".to_string(),
            agent_key_hash: hex::encode(collect::agent_key_hash(seed)),
            tee_key_hash: "e5".repeat(32),
        }
    }

    /// The order a key is taken in: stored and read back, written down, the
    /// API told, the one-time key destroyed; and what each failure leaves.
    #[tokio::test]
    async fn a_key_is_stored_before_the_api_drops_its_copy_and_the_one_time_key_goes_last() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_dir(dir.path(), WALLET);
        let (seed, one_time) = (Secret::new([0xa1; 32]), Secret::new([7; 32]));
        store.set(Slot::SetupKey, &one_time).unwrap();
        store.set(Slot::PendingSetupKey, &Secret::new([8; 32])).unwrap();
        let record = record_of(&seed);

        // The API is told only once the seed reads back and the record is there.
        let told = std::cell::Cell::new(false);
        let e = keep(&store, &seed, &record, async {
            assert_eq!(store.get(Slot::AgentSeed).unwrap().as_deref(), Some(&*seed));
            assert_eq!(store::load_record(dir.path()).unwrap().as_ref(), Some(&record));
            told.set(true);
            anyhow::bail!("/wallet/v1/contract/setup/collected answered 500")
        })
        .await
        .unwrap_err();
        assert!(told.get());
        let e = format!("{e:#}");
        assert!(e.contains("The agent's key is stored") && e.contains("answered 500"), "{e}");
        // the API may still hold its sealed copy: the key that opens it is kept
        assert_eq!(store.get(Slot::SetupKey).unwrap().as_deref(), Some(&*one_time));
        assert!(store.get(Slot::PendingSetupKey).unwrap().is_some());

        // Again, with the API answering: the same seed is no other key, and
        // nothing of the one-time keys is left.
        keep(&store, &seed, &record, async { Ok(()) }).await.unwrap();
        assert_eq!(store.get(Slot::AgentSeed).unwrap().as_deref(), Some(&*seed));
        assert_eq!(one_time_keys(&store).unwrap().len(), 0);
    }

    /// Another key already kept for the wallet is not replaced, the API is
    /// not told, and the one-time key stays, so `forget` and a second
    /// `collect` take the new one.
    #[tokio::test]
    async fn another_key_kept_for_the_wallet_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_dir(dir.path(), WALLET);
        let (kept, new, one_time) = (Secret::new([1; 32]), Secret::new([2; 32]), Secret::new([7; 32]));
        store.set(Slot::AgentSeed, &kept).unwrap();
        store::save_record(dir.path(), &record_of(&kept)).unwrap();
        store.set(Slot::SetupKey, &one_time).unwrap();

        let e = keep(&store, &new, &record_of(&new), async { panic!("the API was told") }).await.unwrap_err().to_string();
        assert!(e.contains("already holds another agent key") && e.contains("forget"), "{e}");
        assert_eq!(store.get(Slot::AgentSeed).unwrap().as_deref(), Some(&*kept));
        assert_eq!(store::load_record(dir.path()).unwrap(), Some(record_of(&kept)));

        // what `forget` does without --setup-key, then the second collect
        store.delete(Slot::AgentSeed).unwrap();
        store::delete_record(dir.path()).unwrap();
        assert_eq!(one_time_keys(&store).unwrap(), vec![one_time]);
        keep(&store, &new, &record_of(&new), async { Ok(()) }).await.unwrap();
        assert_eq!(store.get(Slot::AgentSeed).unwrap().as_deref(), Some(&*new));
    }

    /// `forget` removes the seed and the record, and leaves the one-time key
    /// of a setup to `collect` unless it is told to remove that too.
    #[test]
    fn forget_leaves_the_one_time_key_unless_told() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_dir(dir.path(), WALLET);
        let seed = Secret::new([0xa1; 32]);
        store.set(Slot::AgentSeed, &seed).unwrap();
        store::save_record(dir.path(), &record_of(&seed)).unwrap();
        store.set(Slot::SetupKey, &Secret::new([7; 32])).unwrap();

        assert!(forget_wallet(&store, false).unwrap(), "the one-time key is kept");
        assert!(store.get(Slot::AgentSeed).unwrap().is_none());
        assert!(store::load_record(dir.path()).unwrap().is_none());
        assert_eq!(one_time_keys(&store).unwrap().len(), 1);

        assert!(!forget_wallet(&store, true).unwrap());
        assert_eq!(one_time_keys(&store).unwrap().len(), 0);
        // nothing left is nothing to remove
        assert!(!forget_wallet(&store, true).unwrap());
    }

    /// A setup whose sealed key is gone was collected here when the seed of
    /// the recorded key is stored: the leftover one-time key is destroyed.
    /// With no seed, or the seed of another key, it is not this machine's.
    #[test]
    fn a_setup_with_no_sealed_key_is_collected_only_where_its_seed_is() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::in_dir(dir.path(), WALLET);
        let seed = Secret::new([0xa1; 32]);
        store.set(Slot::SetupKey, &Secret::new([7; 32])).unwrap();

        let gone = |store: &Store| already_collected(store).unwrap_err().to_string();
        assert!(gone(&store).contains("does not hold the agent's key"));
        store.set(Slot::AgentSeed, &seed).unwrap();
        assert!(gone(&store).contains("does not hold the agent's key"), "a seed with no record");
        store::save_record(dir.path(), &record_of(&Secret::new([2; 32]))).unwrap();
        assert!(gone(&store).contains("does not hold the agent's key"), "the record of another key");
        assert_eq!(one_time_keys(&store).unwrap().len(), 1, "a refusal destroys nothing");

        store::save_record(dir.path(), &record_of(&seed)).unwrap();
        already_collected(&store).unwrap();
        assert_eq!(one_time_keys(&store).unwrap().len(), 0);
        assert_eq!(store.get(Slot::AgentSeed).unwrap().as_deref(), Some(&*seed));
    }

    /// `sign` from files to the half: the pair is read from the chain, the
    /// half verifies under it, a second request under the same id is refused,
    /// and a contract that holds another agent key gets no signature.
    #[tokio::test]
    async fn sign_reads_the_pair_from_the_chain_and_signs_one_request_per_id() {
        use custody_core::halves::{sign_half, verify_half, Role, DETERMINISTIC};
        use custody_core::message::{Action, Promise};

        let seed = Secret::new([0xa1; 32]);
        let tee = key(&[0xe2; 32]);
        let pair = KeyHashPair::of(&public_key(&key(&seed)), &public_key(&tee));
        let account = "trader.alice.testnet";
        let now = Duration::from_secs(1_800_000_000);
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path.display().to_string()
        };
        let request = |nonce: u32| RequestMessage {
            chain_id: "testnet".to_string(),
            signer_id: account.to_string(),
            nonce,
            created_at_ns: now.as_nanos() as u64 - 1,
            promise: Promise { receiver_id: "bob.testnet".to_string(), action: Action::Transfer { amount: 5 } },
        };
        let op = write("op.json", r#"{"id":"pay-1","op":{"kind":"transfer","to":"bob.testnet","amount":"5"}}"#.to_string());
        let prepared = |name: &str, msg: &RequestMessage| {
            let half: Value = serde_json::from_str(&sign_half(Role::Tee, &tee, msg, &DETERMINISTIC).to_json()).unwrap();
            (
                write(&format!("{name}-message.json"), serde_json::to_string_pretty(msg).unwrap()),
                write(&format!("{name}-tee.json"), serde_json::to_string_pretty(&half).unwrap()),
            )
        };

        let network = |pair: String| {
            crate::near::fake_rpc::network(&crate::near::fake_rpc::serve(move |request| {
                assert_eq!(request["params"]["method_name"], "w_public_key");
                assert_eq!(request["params"]["account_id"], "trader.alice.testnet");
                assert_eq!(request["params"]["finality"], "final");
                crate::near::fake_rpc::view_result(&Value::String(pair.clone()))
            }))
        };
        let on_chain = network(pair.to_string());

        let first = request(7);
        let (message, tee_half) = prepared("first", &first);
        let files = SignFiles { message: &message, op: &op, tee_half: &tee_half };
        let (half, signed) = signed_half(&on_chain, dir.path(), &seed, account, &files, now).await.unwrap();
        assert!(verify_half(Role::Agent, &pair.agent, &first, &half));
        assert!(signed.contains(&hex::encode(first.hash())) && signed.contains("pay-1"), "{signed}");
        // the same request again is the same operation
        signed_half(&on_chain, dir.path(), &seed, account, &files, now).await.unwrap();

        // another request for the same id: valid in every other way, refused
        let (message, tee_half) = prepared("second", &request(8));
        let files = SignFiles { message: &message, op: &op, tee_half: &tee_half };
        let e = signed_half(&on_chain, dir.path(), &seed, account, &files, now).await.unwrap_err().to_string();
        assert!(e.contains("another hash") && e.contains("pay-1"), "{e}");

        // a contract that holds another agent key, or answers no pair
        let (message, tee_half) = prepared("first", &first);
        let files = SignFiles { message: &message, op: &op, tee_half: &tee_half };
        let others = KeyHashPair::of(&public_key(&key(&[0x40; 32])), &public_key(&tee));
        let e = signed_half(&network(others.to_string()), dir.path(), &seed, account, &files, now).await.unwrap_err().to_string();
        assert!(e.contains("not the agent's key"), "{e}");
        let e = signed_half(&network("ab".to_string()), dir.path(), &seed, account, &files, now).await.unwrap_err().to_string();
        assert!(e.contains("does not answer `w_public_key` with a pair"), "{e}");

        // with a record from setup, the pair has to hold the enclave key checked then
        let record = |tee_key_hash: String| store::Record {
            account: account.to_string(),
            wallet_id: "w-1".to_string(),
            owner: "alice.testnet".to_string(),
            agent_key_hash: hex::encode(pair.agent),
            tee_key_hash,
        };
        store::save_record(dir.path(), &record("e5".repeat(32))).unwrap();
        let e = signed_half(&on_chain, dir.path(), &seed, account, &files, now).await.unwrap_err().to_string();
        assert!(e.contains("not ") && e.contains("checked at setup"), "{e}");
        store::save_record(dir.path(), &record(hex::encode(pair.tee))).unwrap();
        signed_half(&on_chain, dir.path(), &seed, account, &files, now).await.unwrap();
    }

    /// A command names its wallet contract, or reads the one written down.
    #[test]
    fn the_wallet_contract_is_the_named_one_or_the_recorded_one() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(account_of(dir.path(), Some("a.alice.near".to_string())).unwrap(), "a.alice.near");
        let e = account_of(dir.path(), None).unwrap_err().to_string();
        assert!(e.contains("--account"), "{e}");

        store::save_record(
            dir.path(),
            &store::Record {
                account: "trader.alice.near".to_string(),
                wallet_id: "w".to_string(),
                owner: "alice.near".to_string(),
                agent_key_hash: "aa".repeat(32),
                tee_key_hash: "bb".repeat(32),
            },
        )
        .unwrap();
        assert_eq!(account_of(dir.path(), None).unwrap(), "trader.alice.near");
        assert_eq!(account_of(dir.path(), Some("a.alice.near".to_string())).unwrap(), "a.alice.near");
    }
}
