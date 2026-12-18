use outlayer_cli::commands;
use outlayer_cli::config;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "outlayer", version, about = "CLI for deploying, running, and managing OutLayer agents")]
struct Cli {
    /// Verbose output
    #[arg(long, short, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Login with NEAR full access key or wallet API key
    Login {
        /// mainnet (default) or testnet
        #[arg(default_value = "mainnet")]
        network: String,

        /// Login with a custody wallet API key (wk_...) instead of NEAR private key
        #[arg(long)]
        wallet_key: Option<String>,
    },
    /// Show OutLayer banner and version info
    About,
    /// Delete stored credentials
    Logout,
    /// Show current account
    Whoami,
    /// Update the outlayer CLI to the latest release
    Update,
    /// Create a new agent project from template
    Create {
        /// Project name (also used as directory name)
        name: String,

        /// Template: basic (default) or contract (with NEAR RPC bindings)
        #[arg(long, default_value = "basic")]
        template: String,

        /// Parent directory (defaults to current dir)
        #[arg(long)]
        dir: Option<String>,
    },
    /// Deploy agent to OutLayer
    Deploy {
        /// Project name (e.g. my-agent)
        name: String,

        /// WASM URL to deploy (e.g. the FastFS URL `outlayer upload` prints)
        wasm_url: String,

        /// WASM SHA256 hash (auto-computed from URL if omitted)
        #[arg(long)]
        hash: Option<String>,

        /// Build target (default: wasm32-wasip2)
        #[arg(long, default_value = "wasm32-wasip2")]
        target: String,

        /// Deploy version without activating
        #[arg(long)]
        no_activate: bool,
    },
    /// Execute agent
    Run {
        /// Project to run (owner/name, e.g. alice.near/my-agent)
        #[arg(required_unless_present = "wasm")]
        project: Option<String>,

        /// JSON input
        input: Option<String>,

        /// Run from WASM URL
        #[arg(long)]
        wasm: Option<String>,

        /// WASM SHA256 hash (for --wasm)
        #[arg(long)]
        hash: Option<String>,

        /// Input from file
        #[arg(long = "input")]
        input_file: Option<String>,

        /// Async execution (HTTPS only)
        #[arg(long = "async")]
        is_async: bool,

        /// Attached payment to developer (USD, HTTPS only)
        #[arg(long)]
        deposit: Option<String>,

        /// Run a specific version (for project source)
        #[arg(long)]
        version: Option<String>,

        /// Compute limit (instructions)
        #[arg(long)]
        compute_limit: Option<u64>,

        /// Build target (default: wasm32-wasip2)
        #[arg(long, default_value = "wasm32-wasip2")]
        target: String,

        /// Secrets profile to attach (requires --secrets-account)
        #[arg(long)]
        secrets_profile: Option<String>,

        /// Account that owns the secrets (requires --secrets-profile)
        #[arg(long)]
        secrets_account: Option<String>,

        /// NEAR to attach to an on-chain run instead of the estimate (e.g. 0.5). The run takes what
        /// it needs — compute, and the storage of an input above 32 KB and of an output of 1 KB or
        /// more while it is pending — and the rest comes back. At least the estimate for the input
        #[arg(long)]
        attach_near: Option<String>,
    },
    /// Manage payment keys
    Keys {
        #[command(subcommand)]
        command: KeysCommands,
    },
    /// Manage encrypted secrets
    Secrets {
        #[command(subcommand)]
        command: SecretsCommands,
    },
    /// View developer earnings
    Earnings {
        #[command(subcommand)]
        command: Option<EarningsCommands>,
    },
    /// Check project status or poll async call
    Status {
        /// Call ID to poll (omit for project info)
        call_id: Option<String>,
    },
    /// Manage project versions
    Versions {
        #[command(subcommand)]
        command: Option<VersionsCommands>,
    },
    /// Upload file to FastFS (on-chain storage via NEAR transactions)
    Upload {
        /// File to upload
        file: String,

        /// Receiver account (defaults to OutLayer contract)
        #[arg(long)]
        receiver: Option<String>,

        /// MIME type (auto-detected from extension if omitted)
        #[arg(long)]
        mime_type: Option<String>,
    },
    /// List projects for a user
    Projects {
        /// Account ID (defaults to logged-in user)
        account: Option<String>,
    },
    /// Manage payment checks (agent-to-agent payments)
    Checks {
        #[command(subcommand)]
        command: ChecksCommands,

        /// Wallet API key (or set OUTLAYER_WALLET_KEY env var)
        #[arg(long, global = true)]
        api_key: Option<String>,
    },
    /// Redeem a sponsor code (spn_...): a subscription on the wallet's nonce-0 key
    Redeem {
        /// The code, as given
        code: String,

        /// Wallet API key (or set OUTLAYER_WALLET_KEY env var)
        #[arg(long)]
        api_key: Option<String>,

        /// The wallet's nonce-0 key (owner:0:key) when it was issued at random
        /// and cannot be read again — the proof that binds it to this wallet key
        #[arg(long)]
        payment_key: Option<String>,
    },
    /// View execution history
    Logs {
        /// Payment key nonce (defaults to outlayer.toml config)
        #[arg(long)]
        nonce: Option<u32>,

        /// Number of entries
        #[arg(long, default_value = "20")]
        limit: i64,
    },
    /// The agent's key of a wallet contract (Agent On-chain custody): set it
    /// up with the owner, keep it on this machine, sign with it
    WalletContract {
        #[command(subcommand)]
        command: WalletContractCommands,
    },
    /// Manage per-customer sovereign vaults
    Vault {
        #[command(subcommand)]
        command: VaultCommands,
    },
    /// Test WASM module for OutLayer compatibility (requires test-runner feature)
    #[cfg(feature = "test-runner")]
    Test {
        #[command(flatten)]
        args: outlayer_cli::commands::test::TestArgs,
    },
}

#[derive(Subcommand)]
enum KeysCommands {
    /// Create a new payment key
    Create {
        /// Let the key pay only for this project: `owner/name`, or `owner/*`
        /// for every project of one owner. Repeat for several. Without it the
        /// key pays for any project.
        #[arg(long = "project", value_name = "OWNER/NAME")]
        projects: Vec<String>,
    },
    /// List payment keys with balances
    List,
    /// Check payment key balance
    Balance {
        /// Payment key nonce
        nonce: u32,
    },
    /// Print a payment key this machine created
    Show {
        /// Payment key nonce
        nonce: u32,
    },
    /// Top up payment key with the stablecoin
    Topup {
        /// Payment key nonce
        nonce: u32,
        /// Accepted only to refuse it: a top-up with NEAR is done on the website
        #[arg(hide = true)]
        amount: Option<f64>,
        /// Amount in USD, sent as the stablecoin itself. Works on any network.
        #[arg(long)]
        usd: Option<f64>,
    },
    /// Stop a payment key and start its refund: no new calls, then `keys claim` after 24 hours
    Close {
        /// Payment key nonce
        nonce: u32,
    },
    /// Claim a closed key's refund: the unspent stablecoin deposited on chain comes back, the key is deleted
    Claim {
        /// Payment key nonce
        nonce: u32,
    },
    /// Delete payment key (refunds storage; the remaining balance is forfeited — use `keys close` to get it back)
    Delete {
        /// Payment key nonce
        nonce: u32,
    },
    /// Print a custody wallet's nonce-0 key (trial or sponsored), derived again
    TrialKey {
        /// Wallet API key (or set OUTLAYER_WALLET_KEY env var)
        #[arg(long)]
        api_key: Option<String>,
    },
}

#[derive(Subcommand)]
enum SecretsCommands {
    /// Store encrypted secrets (overwrites existing)
    Set {
        /// JSON object: '{"KEY":"value"}'
        secrets: Option<String>,

        /// Secrets profile name
        #[arg(long, default_value = "default")]
        profile: String,

        /// Project accessor (owner/name, e.g. alice.near/my-agent)
        #[arg(long)]
        project: Option<String>,

        /// Repository accessor: refused for new values (OutLayer runs only published .wasm builds)
        #[arg(long, hide = true)]
        repo: Option<String>,

        /// Branch (use with --repo)
        #[arg(long, hide = true)]
        branch: Option<String>,

        /// WASM hash accessor: the row a raw WASM URL run reads under. To
        /// lock a project row to one build, use --build.
        #[arg(long)]
        wasm_hash: Option<String>,

        /// Generate protected variable: PROTECTED_NAME:type (hex16, hex32, hex64, ed25519, ed25519_seed, password, password:N)
        #[arg(long)]
        generate: Vec<String>,

        /// Who may read: allow-all, or whitelist:acc1,acc2 — an entry may carry a
        /// deadline, acc@2026-10-01T00:00:00Z. Omitted: a row that exists keeps
        /// its condition; a new project row admits only you; a new hash row
        /// admits everyone.
        #[arg(long)]
        access: Option<String>,

        /// Bind the secret to a per-customer vault account. The
        /// keystore decrypts via the per-vault master derived from
        /// MPC for that vault. Without this flag, the legacy
        /// default-master path is used.
        #[arg(long)]
        vault_id: Option<String>,

        /// Lock the row to one build: the SHA-256 of the WebAssembly bytes
        /// ("Executed binary" in an execution's details). ANDed with --access
        /// or the default condition; a rebuild cannot read the row until
        /// `secrets access --build <new hash>` moves it. The value stays.
        #[arg(long)]
        build: Option<String>,

        /// Remove the row's build lock. Required to replace a locked row's
        /// condition with --access when no --build is given, and on its own it
        /// strips the lock the row carries.
        #[arg(long)]
        drop_build: bool,

        /// Admit a call only when the account that CALLS the contract is one
        /// the condition names as a reader — no other contract in between. A
        /// DAO or a router calling on your behalf is refused unless --via
        /// names it. Replaces any such rule the row carries.
        #[arg(long)]
        direct: bool,

        /// Contracts calls may come through — a DAO, a router — comma-separated.
        /// With --direct, beside the readers; alone, only these.
        #[arg(long)]
        via: Option<String>,

        /// Remove the row's calling-account rule. Required to replace such a
        /// row's condition with --access when neither --direct nor --via is
        /// given.
        #[arg(long)]
        drop_callers: bool,
    },
    /// Leave a secret for an agent to use with one connector
    SetForAgent {
        /// JSON object: '{"KEY":"value"}'
        secrets: String,

        /// The connector's project (owner/name), as reported by
        /// `GET /subscription/status`. Use this or --wasm-hash.
        #[arg(long)]
        project: Option<String>,

        /// One exact build instead of a project: the secret is then
        /// readable only by that WASM, and a rebuild cannot open it
        #[arg(long)]
        wasm_hash: Option<String>,

        /// Agent wallet key (wk_...). Defaults to $OUTLAYER_WALLET_KEY
        #[arg(long)]
        api_key: Option<String>,

        /// Refuse unless the secret is bound to this vault. The binding
        /// comes from the wallet key, not from this flag — stating it
        /// turns a wrong one into a refusal instead of a secret nobody
        /// can decrypt.
        #[arg(long)]
        vault_id: Option<String>,

        /// Let the agent's own wallet pay the storage deposit (it needs
        /// ~0.11 NEAR). By default the logged-in account pays and the
        /// agent's wallet needs no NEAR at all.
        #[arg(long)]
        agent_pays: bool,
    },
    /// Remove the secret left for an agent. Your account sends it and pays
    /// the gas; the storage deposit returns to the agent's account
    DeleteForAgent {
        /// The connector's project (owner/name). Use this or --wasm-hash.
        #[arg(long)]
        project: Option<String>,

        /// One exact build instead of a project
        #[arg(long)]
        wasm_hash: Option<String>,

        /// Agent wallet key (wk_...). Defaults to $OUTLAYER_WALLET_KEY
        #[arg(long)]
        api_key: Option<String>,

        /// Skip the confirmation. For scripts — the delete cannot be undone
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Update secrets (preserves PROTECTED_*, merges with existing)
    Update {
        /// JSON object to merge: '{"KEY":"value"}'
        secrets: Option<String>,

        /// Secrets profile name
        #[arg(long, default_value = "default")]
        profile: String,

        /// Project accessor (owner/name)
        #[arg(long)]
        project: Option<String>,

        /// Repository accessor: refused for new values (OutLayer runs only published .wasm builds)
        #[arg(long, hide = true)]
        repo: Option<String>,

        /// Branch (use with --repo)
        #[arg(long, hide = true)]
        branch: Option<String>,

        /// WASM hash accessor
        #[arg(long)]
        wasm_hash: Option<String>,

        /// Generate new protected variable: PROTECTED_NAME:type
        #[arg(long)]
        generate: Vec<String>,
    },
    /// List stored secrets (metadata only)
    List,
    /// Change who may read a stored secret; the ciphertext stays
    Access {
        /// Secrets profile name
        #[arg(long, default_value = "default")]
        profile: String,

        /// Project accessor (owner/name)
        #[arg(long)]
        project: Option<String>,

        /// Repository accessor: refused for new values (OutLayer runs only published .wasm builds)
        #[arg(long, hide = true)]
        repo: Option<String>,

        /// Branch (use with --repo)
        #[arg(long, hide = true)]
        branch: Option<String>,

        /// WASM hash accessor
        #[arg(long)]
        wasm_hash: Option<String>,

        /// The new condition: allow-all, or whitelist:acc1,acc2 with optional
        /// acc@deadline entries (UTC, YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DD).
        /// Omit it with --build to move the lock and keep the readers.
        #[arg(long)]
        access: Option<String>,

        /// Also lock the row to one build (SHA-256 of the WebAssembly bytes),
        /// ANDed with --access. How a locked row moves to its next release.
        #[arg(long)]
        build: Option<String>,

        /// Remove the row's build lock. Required to replace a locked row's
        /// condition with --access when no --build is given.
        #[arg(long)]
        drop_build: bool,

        /// Admit a call only when the account that CALLS the contract is one
        /// the condition names as a reader — no other contract in between.
        /// Alone, re-derives the rule from the readers the row keeps.
        #[arg(long)]
        direct: bool,

        /// Contracts calls may come through — a DAO, a router — comma-separated.
        /// With --direct, beside the readers; alone, only these.
        #[arg(long)]
        via: Option<String>,

        /// Remove the row's calling-account rule.
        #[arg(long)]
        drop_callers: bool,
    },
    /// Delete secrets for a profile
    Delete {
        /// Secrets profile name
        #[arg(long, default_value = "default")]
        profile: String,

        /// Project accessor (owner/name)
        #[arg(long)]
        project: Option<String>,

        /// Repository accessor
        #[arg(long)]
        repo: Option<String>,

        /// Branch (use with --repo)
        #[arg(long)]
        branch: Option<String>,

        /// WASM hash accessor
        #[arg(long)]
        wasm_hash: Option<String>,
    },
}

#[derive(Subcommand)]
enum EarningsCommands {
    /// Withdraw blockchain earnings
    Withdraw,
    /// View earnings history
    History {
        /// Filter by source: blockchain, https
        #[arg(long)]
        source: Option<String>,
        /// Number of entries
        #[arg(long, default_value = "20")]
        limit: i64,
    },
}

#[derive(Subcommand)]
enum VersionsCommands {
    /// Switch active version
    Activate {
        /// Version key to activate
        version_key: String,
    },
    /// Remove a version
    Remove {
        /// Version key to remove
        version_key: String,
    },
}

#[derive(Subcommand)]
enum ChecksCommands {
    /// Create a payment check
    Create {
        /// Token contract ID (e.g. 17208628f...a1 for USDC)
        token: String,
        /// Amount in smallest denomination (e.g. 1000000 for 1 USDC)
        amount: String,
        /// Human-readable memo (max 256 chars)
        #[arg(long)]
        memo: Option<String>,
        /// Expiry in seconds (e.g. 86400 for 24h)
        #[arg(long)]
        expires_in: Option<u64>,
    },
    /// Batch create checks from JSON file
    BatchCreate {
        /// JSON file with array of {token, amount, memo?, expires_in?}
        #[arg(long)]
        file: String,
    },
    /// Claim a payment check (full or partial)
    Claim {
        /// Check key received from sender (ed25519:...)
        check_key: String,
        /// Partial claim amount (smallest units). Omit for full claim.
        #[arg(long)]
        amount: Option<String>,
    },
    /// Reclaim unclaimed funds (full or partial)
    Reclaim {
        /// Check ID (pc_...)
        check_id: String,
        /// Partial reclaim amount (smallest units). Omit for full remaining.
        #[arg(long)]
        amount: Option<String>,
    },
    /// Get check status
    Status {
        /// Check ID (pc_...)
        check_id: String,
    },
    /// List payment checks
    List {
        /// Filter by status: unclaimed, claimed, partially_claimed, reclaimed, expired
        #[arg(long)]
        status: Option<String>,
        /// Number of entries
        #[arg(long, default_value = "50")]
        limit: i64,
    },
    /// Peek at check balance by key (before claiming)
    Peek {
        /// Check key (ed25519:...)
        check_key: String,
    },
    /// Sign a message (NEP-413) for external service authentication
    SignMessage {
        /// Message to sign (max 10000 bytes)
        message: String,
        /// Recipient (the service verifying the signature)
        recipient: String,
        /// Base64-encoded 32-byte nonce (auto-generated if omitted)
        #[arg(long)]
        nonce: Option<String>,
    },
}

#[derive(Subcommand)]
enum WalletContractCommands {
    /// Open a setup, print the link for the wallet's owner, wait until the
    /// owner has finished and take the agent's key. The wallet's API key is
    /// read from OUTLAYER_WALLET_KEY or the login
    Setup {
        /// The wallet's owner account, as you know it from the owner (never
        /// from an API answer): the agent's key is held to it
        #[arg(long)]
        owner: String,

        /// The agent's OutLayer wallet id, as `register` answered it (never
        /// from an API answer about the setup): the setup must be this wallet's
        #[arg(long)]
        wallet_id: String,

        /// Print the link and return; take the key later with `collect`
        #[arg(long)]
        no_wait: bool,
    },
    /// Take the agent's key from a setup the owner has finished: verify the
    /// owner's signature, the TEE's key and the account on chain, store the
    /// seed, and tell the API to drop its sealed copy
    Collect {
        /// The wallet's owner account, as you know it from the owner
        #[arg(long)]
        owner: String,

        /// The agent's OutLayer wallet id, as `register` answered it
        #[arg(long)]
        wallet_id: String,
    },
    /// Show the agent's public key and its hash
    Key,
    /// Show the `0s` address of the wallet contract of the agent's key and
    /// the TEE's
    Address,
    /// Sign the agent's half of a prepared request. Refuses unless the
    /// request is the operation that was asked, of this wallet contract, on
    /// this chain, still usable, and signed by the TEE key the contract
    /// holds. Prints the half to stdout and the request it signed to stderr
    Sign {
        /// File with `message` of the API's answer
        #[arg(long)]
        message: String,

        /// File with the body the operation was asked with: {"id", "op"}
        #[arg(long)]
        op: String,

        /// File with `tee_half` of the API's answer
        #[arg(long)]
        tee_half: String,

        /// The wallet contract's account (default: the one `collect` wrote down)
        #[arg(long)]
        account: Option<String>,
    },
    /// Print the `x-agent-*` headers of a request signed by the agent's key
    SignRequest {
        /// The HTTP method in capitals: GET, POST
        #[arg(long)]
        method: String,

        /// The route's path exactly, with no query: /wallet/contract/v1/operations
        #[arg(long)]
        path: String,

        /// File with the body, byte for byte as it is sent (none for a GET)
        #[arg(long)]
        body: Option<String>,

        /// The wallet contract's account (default: the one `collect` wrote down)
        #[arg(long)]
        account: Option<String>,
    },
    /// Remove the agent's key and the record of its wallet contract from
    /// this machine. The one-time key of a setup that was not collected stays
    Forget {
        /// The wallet whose key is removed (default: the one `collect` wrote down)
        #[arg(long)]
        wallet_id: Option<String>,

        /// Also remove the one-time key of the wallet's setup: a setup opened
        /// with it can then never be collected
        #[arg(long)]
        setup_key: bool,
    },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Resume an interrupted `vault init` — runs sign-verification + customer/register
    /// idempotently against an already-deployed vault account.
    Resume {
        /// Vault account ID (e.g. vault.alice.near)
        account: String,
    },
    /// Atomically deploy a new vault on a sub-account, verify, and register
    Init {
        /// Sub-account name (vault is deployed at `<name>.<parent>`)
        #[arg(long, default_value = "vault")]
        name: String,

        /// Parent account (defaults to logged-in user)
        #[arg(long)]
        parent: Option<String>,

        /// Unilateral exit window: '24h', '7d', '30d' (default: 24h)
        #[arg(long, default_value = "24h")]
        exit_window: String,

        /// Optional HTTPS URL to receive vault event webhooks
        /// (vault_registered, vault_verified, recovery_*, etc.).
        /// Stored on the coordinator at registration time. Same
        /// validation as other webhook endpoints — HTTPS only,
        /// no localhost / private IPs.
        #[arg(long)]
        webhook_url: Option<String>,
    },
    /// Display vault state (parent, exit window, recovery, registered TEE keys)
    Status {
        /// Vault account ID (e.g. vault.alice.near)
        account: String,
    },
    /// Verify a vault — view-call `is_vault_verified` and run defense-in-depth checks
    Verify {
        /// Vault account ID
        account: String,
    },
    /// Initiate cessation-triggered recovery (requires DAO `is_ceased == true`)
    InitiateRecovery {
        /// Vault account ID
        account: String,
    },
    /// Initiate parent-only unilateral recovery (no DAO involvement; uses configured exit window)
    InitiateUnilateralRecovery {
        /// Vault account ID
        account: String,
    },
    /// Finalize an in-flight recovery (works for both cessation and unilateral)
    /// and atomically install your locally-generated key on the vault.
    FinalizeRecovery {
        /// Vault account ID
        account: String,
        /// Your locally-generated NEAR public key (`ed25519:<base58>`).
        /// On success it becomes the only full-access key on the
        /// vault; all OutLayer-side TEE keys are deleted atomically.
        new_parent_pubkey: String,
    },
    /// Update the unilateral exit window (parent only; affects only future recoveries)
    SetExitWindow {
        /// Vault account ID
        account: String,
        /// New window: '24h', '7d', '30d'
        window: String,
    },
    /// After a successful recovery, parent adds a key to the vault
    UnlockedAddKey {
        /// Vault account ID
        account: String,
        /// Public key to add (ed25519:...)
        pubkey: String,
        /// Add as full-access key (default: function-call key with 1 NEAR allowance)
        #[arg(long)]
        full_access: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Env var override (rarely needed — network is saved on login)
    let env_net = std::env::var("OUTLAYER_NETWORK").ok();
    let env_net = env_net.as_deref();

    match cli.command {
        Commands::About => {
            commands::about::about();
        }
        Commands::Login { network, wallet_key } => {
            if let Some(wk) = wallet_key {
                commands::auth::login_wallet_key(&network, &wk).await?;
            } else {
                commands::auth::login(&network).await?;
            }
        }
        Commands::Logout => {
            let network = config::resolve_network(env_net, None)?;
            commands::auth::logout(&network)?;
        }
        Commands::Whoami => {
            let network = config::resolve_network(env_net, None)?;
            commands::auth::whoami(&network)?;
        }
        Commands::Update => {
            // self_update is blocking (reqwest::blocking spins its own
            // runtime); run it off the async runtime to avoid a nested-runtime
            // panic. Inner `?` = update result, outer `?` = task join.
            tokio::task::spawn_blocking(commands::update::run).await??;
        }
        Commands::Create { name, template, dir } => {
            let network = config::resolve_network(env_net, None)?;
            commands::create::create(&network, &name, &template, dir).await?;
        }
        Commands::Deploy {
            name,
            wasm_url,
            hash,
            target,
            no_activate,
        } => {
            let network = resolve_with_project(env_net)?;
            commands::deploy::deploy(&network, &name, &wasm_url, hash, &target, no_activate)
                .await?;
        }
        Commands::Run {
            project,
            input,
            wasm,
            hash,
            input_file,
            is_async,
            deposit,
            version,
            compute_limit,
            target,
            secrets_profile,
            secrets_account,
            attach_near,
        } => {
            let network = resolve_with_project(env_net)?;
            let source = if let Some(url) = wasm {
                commands::run::RunSource::WasmUrl { url, hash }
            } else {
                commands::run::RunSource::Project {
                    project_id: project.unwrap(),
                    version,
                }
            };
            let secrets_ref = match (secrets_profile, secrets_account) {
                (Some(profile), Some(account_id)) => {
                    Some(outlayer_cli::api::SecretsRef { profile, account_id })
                }
                (None, None) => None,
                _ => anyhow::bail!("--secrets-profile and --secrets-account must be used together"),
            };
            commands::run::run(
                &network, source, input, input_file, is_async, deposit, compute_limit,
                &target, secrets_ref, attach_near,
            )
            .await?;
        }
        Commands::Keys { command } => {
            let network = resolve_with_project(env_net)?;
            match command {
                KeysCommands::Create { projects } => commands::keys::create(&network, &projects).await?,
                KeysCommands::List => commands::keys::list(&network).await?,
                KeysCommands::Balance { nonce } => {
                    commands::keys::balance(&network, nonce).await?
                }
                KeysCommands::Show { nonce } => commands::keys::show(&network, nonce)?,
                KeysCommands::Topup { nonce, amount, usd } => match (usd, amount) {
                    (Some(usd), _) => commands::keys::topup_usd(&network, nonce, usd).await?,
                    (None, Some(_)) => anyhow::bail!(
                        "The CLI does not top up with NEAR. Do it on the website \
                         (https://app.outlayer.ai/payment-keys), or send the stablecoin: \
                         `outlayer keys topup {nonce} --usd 1`."
                    ),
                    (None, None) => anyhow::bail!(
                        "Say how much: `outlayer keys topup {nonce} --usd 1` sends the stablecoin."
                    ),
                },
                KeysCommands::Close { nonce } => commands::keys::close(&network, nonce).await?,
                KeysCommands::Claim { nonce } => commands::keys::claim(&network, nonce).await?,
                KeysCommands::Delete { nonce } => {
                    commands::keys::delete(&network, nonce).await?
                }
                KeysCommands::TrialKey { api_key } => {
                    commands::redeem::show_nonce0(&network, api_key.as_deref()).await?
                }
            }
        }
        Commands::Redeem { code, api_key, payment_key } => {
            let network = resolve_with_project(env_net)?;
            commands::redeem::redeem(&network, api_key.as_deref(), &code, payment_key.as_deref()).await?;
        }
        Commands::Checks { command, api_key } => {
            let network = resolve_with_project(env_net)?;
            let api_key_ref = api_key.as_deref();
            match command {
                ChecksCommands::Create {
                    token,
                    amount,
                    memo,
                    expires_in,
                } => {
                    commands::checks::create(
                        &network,
                        api_key_ref,
                        &token,
                        &amount,
                        memo.as_deref(),
                        expires_in,
                    )
                    .await?
                }
                ChecksCommands::BatchCreate { file } => {
                    commands::checks::batch_create(&network, api_key_ref, &file).await?
                }
                ChecksCommands::Claim { check_key, amount } => {
                    commands::checks::claim(&network, api_key_ref, &check_key, amount.as_deref())
                        .await?
                }
                ChecksCommands::Reclaim { check_id, amount } => {
                    commands::checks::reclaim(&network, api_key_ref, &check_id, amount.as_deref())
                        .await?
                }
                ChecksCommands::Status { check_id } => {
                    commands::checks::status(&network, api_key_ref, &check_id).await?
                }
                ChecksCommands::List { status, limit } => {
                    commands::checks::list(&network, api_key_ref, status.as_deref(), limit).await?
                }
                ChecksCommands::Peek { check_key } => {
                    commands::checks::peek(&network, api_key_ref, &check_key).await?
                }
                ChecksCommands::SignMessage {
                    message,
                    recipient,
                    nonce,
                } => {
                    commands::checks::sign_message(
                        &network,
                        api_key_ref,
                        &message,
                        &recipient,
                        nonce.as_deref(),
                    )
                    .await?
                }
            }
        }
        Commands::Secrets { command } => {
            let project_config = config::load_project_config().ok();
            let network = config::resolve_network(
                env_net,
                project_config.as_ref().and_then(|c| c.network.as_deref()),
            )?;
            match command {
                SecretsCommands::Set {
                    secrets,
                    profile,
                    project,
                    repo,
                    branch,
                    wasm_hash,
                    generate,
                    access,
                    vault_id,
                    build,
                    drop_build,
                    direct,
                    via,
                    drop_callers,
                } => {
                    commands::secrets::set(
                        &network,
                        project_config.as_ref(),
                        secrets,
                        &profile,
                        project,
                        repo,
                        branch,
                        wasm_hash,
                        generate,
                        access.as_deref(),
                        vault_id,
                        build.as_deref(),
                        drop_build,
                        direct,
                        via.as_deref(),
                        drop_callers,
                    )
                    .await?
                }
                SecretsCommands::SetForAgent {
                    secrets,
                    project,
                    wasm_hash,
                    api_key,
                    vault_id,
                    agent_pays,
                } => {
                    commands::secrets::set_for_agent(
                        &network,
                        secrets,
                        outlayer_cli::api::AgentSecretScope::from_flags(project, wasm_hash)?,
                        api_key.as_deref(),
                        vault_id,
                        agent_pays,
                    )
                    .await?
                }
                SecretsCommands::DeleteForAgent {
                    project,
                    wasm_hash,
                    api_key,
                    yes,
                } => {
                    commands::secrets::delete_for_agent(
                        &network,
                        outlayer_cli::api::AgentSecretScope::from_flags(project, wasm_hash)?,
                        api_key.as_deref(),
                        yes,
                    )
                    .await?
                }
                SecretsCommands::Update {
                    secrets,
                    profile,
                    project,
                    repo,
                    branch,
                    wasm_hash,
                    generate,
                } => {
                    commands::secrets::update(
                        &network,
                        project_config.as_ref(),
                        secrets,
                        &profile,
                        project,
                        repo,
                        branch,
                        wasm_hash,
                        generate,
                    )
                    .await?
                }
                SecretsCommands::List => commands::secrets::list(&network).await?,
                SecretsCommands::Access {
                    profile,
                    project,
                    repo,
                    branch,
                    wasm_hash,
                    access,
                    build,
                    drop_build,
                    direct,
                    via,
                    drop_callers,
                } => {
                    commands::secrets::access(
                        &network,
                        project_config.as_ref(),
                        &profile,
                        project,
                        repo,
                        branch,
                        wasm_hash,
                        access.as_deref(),
                        build.as_deref(),
                        drop_build,
                        direct,
                        via.as_deref(),
                        drop_callers,
                    )
                    .await?
                }
                SecretsCommands::Delete {
                    profile,
                    project,
                    repo,
                    branch,
                    wasm_hash,
                } => {
                    commands::secrets::delete(
                        &network,
                        project_config.as_ref(),
                        &profile,
                        project,
                        repo,
                        branch,
                        wasm_hash,
                    )
                    .await?
                }
            }
        }
        Commands::Earnings { command } => {
            let network = resolve_with_project(env_net)?;
            match command {
                None => commands::earnings::show(&network).await?,
                Some(EarningsCommands::Withdraw) => {
                    commands::earnings::withdraw(&network).await?
                }
                Some(EarningsCommands::History { source, limit }) => {
                    commands::earnings::history(&network, source, limit).await?
                }
            }
        }
        Commands::Status { call_id } => {
            let project_config = config::load_project_config()?;
            let network = config::resolve_network(
                env_net,
                project_config.network.as_deref(),
            )?;
            commands::status::status(&network, &project_config, call_id).await?;
        }
        Commands::Versions { command } => {
            let project_config = config::load_project_config()?;
            let network = config::resolve_network(
                env_net,
                project_config.network.as_deref(),
            )?;
            match command {
                None => commands::versions::list(&network, &project_config).await?,
                Some(VersionsCommands::Activate { version_key }) => {
                    commands::versions::activate(&network, &project_config, &version_key).await?
                }
                Some(VersionsCommands::Remove { version_key }) => {
                    commands::versions::remove(&network, &project_config, &version_key).await?
                }
            }
        }
        Commands::Upload {
            file,
            receiver,
            mime_type,
        } => {
            let network = resolve_with_project(env_net)?;
            commands::upload::upload(&network, &file, receiver, mime_type).await?;
        }
        Commands::Projects { account } => {
            let network = resolve_with_project(env_net)?;
            commands::projects::list(&network, account).await?;
        }
        Commands::Logs { nonce, limit } => {
            let project_config = config::load_project_config().ok();
            let network = config::resolve_network(
                env_net,
                project_config.as_ref().and_then(|c| c.network.as_deref()),
            )?;
            commands::logs::logs(&network, project_config.as_ref(), nonce, limit).await?;
        }
        Commands::WalletContract { command } => {
            let network = resolve_with_project(env_net)?;
            match command {
                WalletContractCommands::Setup { owner, wallet_id, no_wait } => {
                    commands::wallet_contract::setup(&network, &owner, &wallet_id, no_wait).await?
                }
                WalletContractCommands::Collect { owner, wallet_id } => {
                    commands::wallet_contract::collect(&network, &owner, &wallet_id).await?
                }
                WalletContractCommands::Key => commands::wallet_contract::key_info(&network)?,
                WalletContractCommands::Address => commands::wallet_contract::address(&network)?,
                WalletContractCommands::Sign { message, op, tee_half, account } => {
                    commands::wallet_contract::sign(&network, &message, &op, &tee_half, account).await?
                }
                WalletContractCommands::SignRequest { method, path, body, account } => {
                    commands::wallet_contract::sign_request(&network, &method, &path, body.as_deref(), account)?
                }
                WalletContractCommands::Forget { wallet_id, setup_key } => {
                    commands::wallet_contract::forget(&network, wallet_id.as_deref(), setup_key)?
                }
            }
        }
        Commands::Vault { command } => {
            let network = resolve_with_project(env_net)?;
            match command {
                VaultCommands::Init {
                    name,
                    parent,
                    exit_window,
                    webhook_url,
                } => {
                    commands::vault::init(
                        &network,
                        &name,
                        parent,
                        &exit_window,
                        webhook_url.as_deref(),
                    )
                    .await?
                }
                VaultCommands::Resume { account } => {
                    commands::vault::resume(&network, &account).await?
                }
                VaultCommands::Status { account } => {
                    commands::vault::status(&network, &account).await?
                }
                VaultCommands::Verify { account } => {
                    commands::vault::verify(&network, &account).await?
                }
                VaultCommands::InitiateRecovery { account } => {
                    commands::vault::initiate_recovery(&network, &account).await?
                }
                VaultCommands::InitiateUnilateralRecovery { account } => {
                    commands::vault::initiate_unilateral_recovery(&network, &account).await?
                }
                VaultCommands::FinalizeRecovery { account, new_parent_pubkey } => {
                    commands::vault::finalize_recovery(&network, &account, &new_parent_pubkey).await?
                }
                VaultCommands::SetExitWindow { account, window } => {
                    commands::vault::set_exit_window(&network, &account, &window).await?
                }
                VaultCommands::UnlockedAddKey {
                    account,
                    pubkey,
                    full_access,
                } => {
                    commands::vault::unlocked_add_key(&network, &account, &pubkey, full_access)
                        .await?
                }
            }
        }
        #[cfg(feature = "test-runner")]
        Commands::Test { args } => {
            commands::test::run(&args).await?
        }
    }

    Ok(())
}

/// Resolve network, trying project config if available
fn resolve_with_project(env_net: Option<&str>) -> anyhow::Result<config::NetworkConfig> {
    let project_config = config::load_project_config().ok();
    config::resolve_network(
        env_net,
        project_config.as_ref().and_then(|c| c.network.as_deref()),
    )
}
