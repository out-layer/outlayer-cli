# OutLayer CLI

Command-line tool for deploying, running, and managing [OutLayer](https://outlayer.ai) agents.

```bash
outlayer login                                              # Import NEAR full access key
outlayer create my-agent                                    # Create project from template
outlayer deploy my-agent                                    # Deploy agent to OutLayer
outlayer run alice.near/my-agent '{"command": "hello"}'     # Execute agent
```

## Install

### Quick install (macOS / Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/out-layer/outlayer-cli/main/install.sh | sh
```

### From crates.io (requires [Rust](https://rustup.rs))

```bash
cargo install outlayer-cli
```

### From GitHub source

```bash
cargo install --git https://github.com/out-layer/outlayer-cli
```

### GitHub Releases

Pre-built binaries for macOS (ARM/x86), Linux (x86/ARM), and Windows are available on the [Releases](https://github.com/out-layer/outlayer-cli/releases) page.

## Quick Start

```bash
# 1. Login (prompts for Account ID and Private Key)
outlayer login              # mainnet
outlayer login testnet      # testnet

# 2. Create a new agent
outlayer create my-agent                    # basic template (stdin/stdout)
outlayer create my-agent --template contract # with OutLayer SDK (VRF, storage, RPC)
cd my-agent

# 3. Edit src/main.rs, build, upload the .wasm and deploy it
./build.sh
outlayer upload out/my-agent.wasm
outlayer deploy my-agent <FastFS URL printed by upload>

# 4. Create a payment key for HTTPS calls
outlayer keys create

# 5. Run your agent
outlayer run alice.near/my-agent '{"command": "hello"}'
```

## Commands

### Auth

| Command | Description |
|---------|-------------|
| `outlayer login` | Import NEAR full access key (mainnet) |
| `outlayer login testnet` | Login to testnet |
| `outlayer logout` | Delete stored credentials |
| `outlayer whoami` | Show current account and network |

### Project Workflow

| Command | Description |
|---------|-------------|
| `outlayer create <name>` | Create project from template (basic) in `./<name>/` |
| `outlayer create <name> --template contract` | Create with OutLayer SDK (VRF, storage, RPC) |
| `outlayer create <name> --dir /path` | Create in a custom directory |
| `outlayer deploy <name> <wasm-url>` | Deploy a published .wasm (FastFS URL from `outlayer upload`, or any URL) |
| `outlayer deploy <name> --no-activate` | Deploy without activating |
| `outlayer run <project> [input]` | Execute agent (HTTPS or on-chain fallback) |
| `outlayer projects [account]` | List projects for a user |
| `outlayer status [call_id]` | Project info or poll async call |

A version is a published `.wasm`, named by its sha256: what a caller runs and pays for is
exactly the file you deployed, and it cannot change under that version afterwards. For a
reproducible build — the same pinned Docker image, the same hash on every machine — use
`scripts/build_github_wasm.sh` from the [OutLayer repository](https://github.com/out-layer/outlayer).

```bash
# Run from project (uses payment key if available, else on-chain NEAR)
outlayer run alice.near/my-agent '{"command": "hello"}'
outlayer run alice.near/my-agent --input request.json             # input from file
outlayer run alice.near/my-agent '{"command": "heavy"}' --async           # async (HTTPS only)
outlayer run alice.near/my-agent '{"command": "premium"}' --deposit 0.01  # attached deposit
outlayer run alice.near/my-agent '{}' --compute-limit 1000000000          # custom compute limit
outlayer run --wasm <url> '{}' --attach-near 0.5                         # on-chain: attach 0.5 NEAR, unused refunded

# On-chain, the CLI attaches the estimate for the compute and the input it sends. An output of
# 1 KB or more is held in the contract until the request settles, at 0.00001 NEAR per byte, out of
# what is attached: a run whose output does not fit fails with `output_storage_unpaid:` and the
# amount to attach. --attach-near attaches more; whatever the run does not use is refunded.

# Attach secrets to execution (secrets must be stored via `outlayer secrets set`)
outlayer run alice.near/my-agent '{}' --secrets-profile default --secrets-account alice.near

# Run from WASM URL (on-chain) — FastFS, any HTTP URL
outlayer run --wasm https://alice.near.fastfs.io/outlayer.near/abc.wasm '{"cmd": "hi"}'
outlayer run --wasm https://example.com/file.wasm --hash abc123... '{}'

# List your projects
outlayer projects
outlayer projects bob.near
```

### Secrets

| Command | Description |
|---------|-------------|
| `outlayer secrets set '{"KEY":"val"}'` | Encrypt and store secrets |
| `outlayer secrets set-for-agent '{"KEY":"val"}' --project <owner>/<name>` | Leave a secret for an agent to use with one connector |
| `outlayer secrets access --project <owner>/<name> --profile <p> --access <cond>` | Change who may read a stored secret (`update_access`); grant or revoke an agent without re-storing |
| `outlayer secrets update '{"KEY":"val"}'` | Merge with existing (preserves PROTECTED_*) |
| `outlayer secrets set --generate PROTECTED_X:hex32` | Generate protected secret in TEE |
| `outlayer secrets list` | List stored secrets (metadata only) |
| `outlayer secrets delete` | Delete secrets for a profile |

```bash
# Set secrets (JSON object, overwrites existing)
outlayer secrets set '{"API_KEY":"sk-...","DB_URL":"postgres://..."}'
outlayer secrets set '{"API_KEY":"sk-..."}' --project alice.near/my-agent
outlayer secrets set '{"API_KEY":"sk-..."}' --wasm-hash abc123...   # the row a raw WASM URL run reads under
# A row bound to a GitHub repository can only be deleted:
outlayer secrets delete --repo github.com/user/repo --branch main

# Lock a project's row to one build: only a run of these exact bytes reads it, a rebuild is refused.
# The hash is "Executed binary" in an execution's details. Move it to the next release with `access`.
outlayer secrets set '{"SIGNING_KEY":"..."}' --project alice.near/oracle --build <sha256>
outlayer secrets access --project alice.near/oracle --access whitelist:alice.near --build <new sha256>

# Direct calls only: a call reads the row only when the account that CALLS the contract is one the
# condition names — no other contract in between. Without it, a contract you sign any transaction
# to can relay a call naming your secret into the project it is bound to, under your name.
outlayer secrets set '{"SIGNING_KEY":"..."}' --project alice.near/oracle --direct
outlayer secrets access --project alice.near/oracle --direct --via dao.sputnik-dao.near   # and through this DAO
outlayer secrets access --project alice.near/oracle --drop-callers                        # remove the rule

# Generate protected secrets in TEE (values never visible)
outlayer secrets set --generate PROTECTED_MASTER_KEY:hex32
outlayer secrets set '{"API_KEY":"sk-..."}' --generate PROTECTED_DB:hex64   # mixed

# Access control
outlayer secrets set '{"KEY":"val"}' --access allow-all                      # everyone who names it
outlayer secrets set '{"KEY":"val"}' --access whitelist:alice.near,bob.near
outlayer secrets set '{"KEY":"val"}' --access whitelist:me.near,agent@2026-10-01T00:00:00Z   # a grant that lapses
outlayer secrets access --project me.near/app --profile default --access whitelist:me.near    # change who may read; the value stays
# Without --access: a row that exists keeps its condition; a new project row admits only you;
# a new hash-bound row admits everyone.

# Update (merge with existing, preserves all PROTECTED_* variables)
outlayer secrets update '{"NEW_KEY":"val"}' --project alice.near/my-agent
outlayer secrets update --generate PROTECTED_NEW:ed25519

# Generation types: hex16, hex32, hex64, ed25519, ed25519_seed, password, password:N

# List / delete
outlayer secrets list
outlayer secrets delete --project alice.near/my-agent
outlayer secrets delete --profile production
```

Default accessor: `--project` auto-resolved from `outlayer.toml` if present.

#### A secret for an agent

`secrets set` stores a secret for **your own** project. `set-for-agent` stores
one for a **custody agent** to use with somebody else's connector — the API key
a connector needs on the agent's behalf. It is sealed to the agent's own key,
stored on chain under the agent's name, and readable by that agent alone.

```bash
export OUTLAYER_WALLET_KEY=wk_...   # the agent's wallet key

# The logged-in account pays the storage, so the agent needs no NEAR
outlayer secrets set-for-agent '{"MAILGUN_KEY":"key-..."}' \
  --project connectors.outlayer.near/near-email

# Or let the agent's own wallet pay (it needs ~0.11 NEAR)
outlayer secrets set-for-agent '{"MAILGUN_KEY":"key-..."}' \
  --project connectors.outlayer.near/near-email --agent-pays

# Refuse unless the secret lands under the vault you expect
outlayer secrets set-for-agent '{"MAILGUN_KEY":"key-..."}' \
  --project connectors.outlayer.near/near-email --vault-id vault.alice.near
```

The plaintext never leaves the machine: the key it is sealed to is fetched under
the agent's own authentication, and only ciphertext is sent. Nothing is signed
or sent until the prepared call has been checked field by field — receiver,
method, project, ciphertext, audience, vault and deposit — so a wrong answer
becomes a refusal rather than a signature.

### Payment Keys

Payment keys are required for HTTPS API calls. Created separately (requires USDC top-up).

| Command | Description |
|---------|-------------|
| `outlayer keys create [--project owner/name]…` | Create a new payment key; `--project` (repeatable, `owner/*` for all of one owner's projects) lets it pay only for those projects |
| `outlayer keys list` | List keys with balances |
| `outlayer keys balance <nonce>` | Check key balance |
| `outlayer keys topup <nonce> --usd <amount>` | Top up with the stablecoin (any network). A top-up with NEAR is on the website |
| `outlayer keys delete <nonce>` | Delete key (refunds storage) |
| `outlayer keys trial-key [--api-key wk_...]` | Print a custody wallet's nonce-0 key (trial or sponsored); it is derived, so it is read again rather than stored |

### Sponsor codes

A sponsor code (`spn_...`) puts a subscription on a custody wallet's nonce-0 key, paid by whoever gave you the code. The key is created if the wallet has none; the trial, if claimed, is converted.

```bash
outlayer redeem spn_... --api-key wk_...     # or OUTLAYER_WALLET_KEY
KEY=$(outlayer redeem spn_...)               # stdout is the payment key alone
```

A code that cannot be redeemed answers `sponsor_code_invalid`, whatever the reason — ask whoever gave it. `sponsor_cannot_top_up` means the key already holds more than the code gives. A key carries one sponsor while its grant is live; once it ends, another code can be redeemed — never one this wallet redeemed before. A nonce-0 key issued at random before keys were derived (`payment_key_not_recoverable`) redeems with `--payment-key <owner:0:key>`; the answer is the derived key that replaces it.

### Payment Checks (Agent-to-Agent)

Trustless agent-to-agent payments via ephemeral intents accounts. Requires a wallet API key (`outlayer register` or `POST /register`).

| Command | Description |
|---------|-------------|
| `outlayer checks create <token> <amount>` | Create a payment check |
| `outlayer checks batch-create --file <path>` | Batch create checks from JSON file |
| `outlayer checks claim <check_key>` | Claim a check (full or partial) |
| `outlayer checks reclaim <check_id>` | Reclaim unclaimed funds (full or partial) |
| `outlayer checks status <check_id>` | Check status of a payment check |
| `outlayer checks list` | List your payment checks |
| `outlayer checks peek <check_key>` | Check balance of a check by key |

```bash
# Create a check for 1 USDC with memo and 24h expiry
outlayer checks create 17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1 1000000 \
  --memo "Payment for task" --expires-in 86400

# Claim (full)
outlayer checks claim 9f8a7b6c...64-hex-key

# Partial claim (take 0.5 USDC out of 1 USDC)
outlayer checks claim 9f8a7b6c...64-hex-key --amount 500000

# Reclaim (sender takes back)
outlayer checks reclaim 3a2b1c0d-4e5f-6a7b-8c9d-0e1f2a3b4c5d

# Partial reclaim
outlayer checks reclaim 3a2b1c0d-4e5f-6a7b-8c9d-0e1f2a3b4c5d --amount 300000

# Check status
outlayer checks status 3a2b1c0d-4e5f-6a7b-8c9d-0e1f2a3b4c5d

# List unclaimed checks
outlayer checks list --status unclaimed

# Peek at check balance before claiming
outlayer checks peek 9f8a7b6c...64-hex-key

# Batch create from JSON
outlayer checks batch-create --file checks.json
# checks.json format: [{"token":"...","amount":"...","memo":"...","expires_in":86400}, ...]
```

A transfer the solver relay does not confirm in time is not an error. `create`
prints `status: creating` — the `check_key` is printed too, keep it — and
`claim` / `reclaim` print `status: processing` with the request to poll. The
transfer settles on its own; do not run the command again. `checks status`
shows the check moving on (`creating` → `unclaimed`, or `failed` if the funding
never executed and nothing moved). A batch that stops part way prints the checks
it created and exits with the reason the rest were not.

### Wallet contract (Agent On-chain custody)

An agent with on-chain custody keeps its main balance in a wallet contract on
NEAR, which moves funds only under two ML-DSA-65 signatures: the agent's and
one from OutLayer's enclave. These commands hold the agent's side on this
machine: they set the agent's key up with the wallet's owner, keep its seed,
and sign with it. They send no key anywhere, and they do not ask for an
operation, send one or relay one: the agent calls the API itself
(`/wallet/contract/v1/operations`) and brings what the API answered to `sign`.

| Command | Description |
|---------|-------------|
| `outlayer wallet-contract setup --owner <account> --wallet-id <id> [--no-wait]` | Open a setup, print the link for the owner, wait until the owner has finished, then take the key as `collect` does. `--no-wait` prints the link and returns |
| `outlayer wallet-contract collect --owner <account> --wallet-id <id>` | Take the agent's key from a setup the owner has finished |
| `outlayer wallet-contract key` | The agent's public key (base64) and its hash |
| `outlayer wallet-contract address` | The `0s` address of the wallet contract of the agent's key and the TEE's |
| `outlayer wallet-contract sign --message <file> --op <file> --tee-half <file> [--account <id>]` | The agent's half of a prepared request, to stdout |
| `outlayer wallet-contract sign-request --method <M> --path <path> [--body <file>] [--account <id>]` | The `x-agent-*` headers of a signed request, as JSON |
| `outlayer wallet-contract forget [--wallet-id <id>] [--setup-key]` | Remove the agent's seed and the record of its wallet contract from this machine. The one-time key of a setup that was not collected stays, unless `--setup-key` removes it too |

```bash
export OUTLAYER_WALLET_KEY=wk_...     # the wallet's API key, for setup and collect only

# 1. Set up. The link goes to the wallet's owner; the command waits for them.
outlayer wallet-contract setup --owner alice.near --wallet-id 7c9e6679-7425-40de-944b-e07fc1f90ae7

# 2. Ask for an operation: sign the request, send it yourself.
echo -n '{"id":"pay-1","op":{"kind":"transfer","to":"bob.near","amount":"1000000000000000000000000"}}' > op.json
outlayer wallet-contract sign-request --method POST --path /wallet/contract/v1/operations --body op.json
#    -> x-agent-account, x-agent-timestamp, x-agent-nonce, x-agent-signature
#    Send the file byte for byte: `curl --data-binary @op.json`. `curl -d @op.json`
#    drops line breaks, and a body that is not the signed bytes is a 401.

# 3. Save `message` and `tee_half` of the answer to files, then sign your half.
outlayer wallet-contract sign --message message.json --op op.json --tee-half tee_half.json > agent_half.json

# 4. Relay it yourself: POST /wallet/contract/v1/operations/pay-1/relay with {"agent_half": <agent_half.json>},
#    under the four x-agent-* headers of `wallet-contract sign-request` for that method, path and body
```

`--owner` is the owner's account as you know it from the owner, and
`--wallet-id` is the agent's OutLayer wallet id as `register` answered it:
neither is taken from an API answer about the setup, and a setup the API names
for another wallet is refused. `setup` makes the link as
`https://app.outlayer.ai/wallet/custody#to=<hash>&setup=<token>` only from a
token of 64 characters of lowercase hex, and waits for the owner until the
setup ends, at most 24 hours; every ask of the API or the RPC has 30 seconds
to answer. While it waits for the owner, an ask that fails is printed and
asked again; a refusal (a 4xx answer) ends the wait.

`collect` takes nothing on the API's word. It opens the sealed
bytes with the setup's one-time key, which never left this machine; verifies
the owner's NEP-413 signature over the message it builds itself, and reads on
chain that the key that made it is a full-access key of the owner; checks the
keystore's statement of the TEE's key for this owner and wallet, the
`wallet-two-key-ml-dsa-65` standard and a key root this build of the CLI
accepts, and that the keystore DAO approves that keystore; accepts the account
only as the `0s` address of the two keys, the owner's account or an account
under it; and reads on chain that the account runs a build this CLI knows and
holds exactly the two keys' hashes. Then it stores the seed, reads it back,
tells the API to drop its sealed copy, and destroys the one-time key. A step
that fails leaves the later ones undone; run `collect` again.

A machine that already holds the key of another wallet (in the same
`OUTLAYER_HOME`) is refused by `setup` and `collect` before anything is asked
of the API. A key already stored for the same wallet is not replaced by a
different one: `collect` says so and the setup stays open; `forget`, then
`collect` again, takes the new key. `forget` leaves the setup's one-time key in
place for that reason; `--setup-key` removes it, after which a setup opened
with it can never be collected.

`sign` reads the contract's pair of key hashes from the chain and refuses unless
all of this holds, naming the check that did not:

- the request is of this wallet contract and for the network the CLI addresses;
- the key on this machine is the contract's agent key;
- the request is exactly what the operation in `--op` builds: the same
  receiver, action, amounts, arguments and gas;
- the request was made no later than this machine's clock says and is still
  usable (a wallet contract takes one for 600 seconds). The enclave dates a
  request one minute back, so a clock more than a minute slow refuses valid
  requests: set the clock;
- the TEE's half verifies under the TEE key the contract holds;
- no request with another hash was signed for this operation id before. The
  hash signed under each id is written down in
  `~/.outlayer/{network}/wallet-contract-signed/`, one file per operation, and
  kept: the files are never removed. A file left empty by a signing that was
  cut short refuses its id; ask under a new id. In a container whose
  `OUTLAYER_HOME` does not outlive it the files go with it, and so does this
  check across restarts: mount the directory to keep it.

It signs for `transfer`, `call`, `intents_transfer` and `withdraw`, the two
NEAR Intents kinds on mainnet only. It refuses
`swap` and `cross_chain_withdraw`: their requests go to a 1Click deposit
address, and reading 1Click's quote for it is done by `@outlayer/sdk`. The
request it signed is printed to stderr, field by field, with its hash.

`--op` is the body the operation was asked with (`{"id": …, "op": …}`, these
two fields and no other; the id is 1 to 64 characters of letters, digits, `-`
and `_`), the same file `sign-request --body` signed. `--account` names the wallet contract;
without it the one `collect` wrote down is used.

**Where the seed is kept.** One store per platform, chosen when the CLI is
built, with no fallback to another: the login keychain on macOS and the
Credential Manager on Windows, in an item named by the network and the wallet
id; and on Linux the file `~/.outlayer/{network}/agent-seed.json`, written with
mode `0600` in a directory the CLI creates with mode `0700`, and naming the
wallet it is of. An `OUTLAYER_HOME` holds one agent key per network: the key of
a second wallet goes under another `OUTLAYER_HOME`. In a
container with no store, set `OUTLAYER_AGENT_SEED` to the seed (64 characters of
lowercase hex); it is read in place of the stored one. The seed is never taken
on a command line and never printed.

A process running as the same user can read the seed, whichever of these holds
it: the keychain item, the file, the environment. That includes the agent's own
programs. The store keeps the seed from other users of the machine; it does
not keep it from code the agent runs. The seed belongs outside OutLayer: not in
OutLayer secrets, and not where a program running as the wallet contract's
account can read it.

A lost seed is not lost funds: the key comes from the owner's signature, so a
new setup for the same wallet, signed by the owner with the same key of theirs,
makes the same agent key.

### Upload (FastFS)

Upload files to on-chain storage via NEAR transactions (indexed by FastFS).

| Command | Description |
|---------|-------------|
| `outlayer upload <file>` | Upload file to FastFS |
| `outlayer upload <file> --receiver <account>` | Custom receiver (default: OutLayer contract) |
| `outlayer upload <file> --mime-type <type>` | Override MIME type |

```bash
outlayer upload ./target/wasm32-wasip2/release/my-agent.wasm
# Uploading to FastFS...
#   File: ./target/wasm32-wasip2/release/my-agent.wasm
#   Size: 234567 bytes
#   SHA256: abcdef...
# Upload complete!
# FastFS URL: https://alice.near.fastfs.io/outlayer.near/abcdef.wasm
```

### Versions

| Command | Description |
|---------|-------------|
| `outlayer versions` | List project versions |
| `outlayer versions activate <key>` | Switch active version |
| `outlayer versions remove <key>` | Remove a version |

### Earnings

| Command | Description |
|---------|-------------|
| `outlayer earnings` | View developer earnings |
| `outlayer earnings withdraw` | Withdraw blockchain earnings |
| `outlayer earnings history` | View earnings history |

### Logs

| Command | Description |
|---------|-------------|
| `outlayer logs` | View execution history |
| `outlayer logs --nonce 2 --limit 50` | Specific key, more entries |

### Test (local WASM validation)

Run a WASM module locally with wasmtime and check it's compatible with NEAR
OutLayer — correct binary format (WASI P1 or P2), fuel metering, stdin→stdout
handling, and output size limits — before deploying.

This is an opt-in feature: it pulls in the wasmtime runtime, so it is **not**
in the default build. Build with the `test-runner` feature:

```bash
cargo install --git https://github.com/out-layer/outlayer-cli --features test-runner
# or from a local checkout:
cargo build --release --features test-runner
```

```bash
# build your module (WASI P1 or P2 component both work)
cargo build --target wasm32-wasip2 --release

# validate it
outlayer test \
  --wasm target/wasm32-wasip2/release/echo-ark.wasm \
  --input '{"message":"hello outlayer","n":42}'
```

Output:

```
Detected: WASI Preview 2 Component
Execution successful!

Results:
  - Fuel consumed: 8866 instructions
  - Output size: 67 bytes

Output:
unknown said "{"message":"hello outlayer","n":42}" at block unknown

All checks passed! Module is compatible with NEAR OutLayer.
```

> The echo example prints a plain string, so you'll see a
> `Warning: Output is not valid JSON` — that's expected here. OutLayer
> contracts normally return JSON; the warning only flags non-JSON output, it
> does not fail the check.

| Flag | Default | Description |
|------|---------|-------------|
| `--wasm <PATH>` | required | Path to the `.wasm` file |
| `--input <JSON>` | `{}` | Input JSON passed on stdin |
| `--input-file <PATH>` | - | Read input JSON from a file instead |
| `--max-instructions <N>` | `10000000000` | Fuel limit |
| `--max-memory-mb <N>` | `128` | Memory limit |
| `--env KEY=value` | - | Set an env var (repeatable) |
| `--verbose` | - | Print the module's stderr |

**Scope:** `outlayer test` validates pure compute and stdin→stdout I/O. It does
**not** emulate OutLayer host functions (`near:rpc`, `near:storage`, etc.) — by
design. Modules that call those should be tested on testnet with `outlayer run`.

## Global Flags

```bash
outlayer --verbose ...            # Verbose output
outlayer --json ...               # JSON output
OUTLAYER_NETWORK=testnet outlayer run ...  # Override network via env
```

## Configuration

### Credentials

Stored at `~/.outlayer/{network}/credentials.json`. On Linux and macOS the file is written with mode `0600` (only its owner reads and writes it), whatever mode a file it replaces had; on Windows it has the permissions of the user's profile directory. It holds the account's private key (a NEAR full access key) or, after `login --wallet-key`, the wallet's API key.

After login, the active network is saved to `~/.outlayer/default-network`. If not set, the CLI auto-detects based on which network has credentials.

### Project Config

`outlayer.toml` in your project root (created by `outlayer create`):

```toml
[project]
name = "my-agent"
owner = "alice.near"

[build]
target = "wasm32-wasip2"
source = "wasm_url"

[run]
payment_key_nonce = 1
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `OUTLAYER_HOME` | Config directory (default: `~/.outlayer`) |
| `OUTLAYER_NETWORK` | Network: `mainnet` or `testnet` |
| `PAYMENT_KEY` | Payment key for `outlayer run` (format: `owner:nonce:secret`) |
| `OUTLAYER_WALLET_KEY` | Custody wallet API key (`wk_...`) for `checks`, `redeem`, `keys trial-key` and `wallet-contract setup` / `collect` |
| `OUTLAYER_AGENT_SEED` | The seed of the agent's key of a wallet contract (64 characters of lowercase hex), read in place of the stored one by `wallet-contract` |
| `OUTLAYER_RPC_URL` | NEAR RPC endpoint for the network being addressed |

## Testing

Integration tests run against testnet, spend testnet NEAR and take minutes,
so they run only when asked for: set `OUTLAYER_LIVE_TESTS=1`. Without it every
live test prints `SKIP` and `cargo test` stays fast. Requires `outlayer login
testnet`. Run them before a release and after any change to the commands they
cover.

Execution tests auto-detect: if `TESTNET_PAYMENT_KEY` is set, calls go via HTTPS API; otherwise they use on-chain `request_execution` (costs ~0.002 NEAR per call).

```bash
# Run all tests (on-chain mode — no payment key needed)
OUTLAYER_LIVE_TESTS=1 cargo test --test integration -- --show-output

# With payment key (HTTPS mode — faster, no NEAR cost)
TESTNET_PAYMENT_KEY="owner:nonce:secret" OUTLAYER_LIVE_TESTS=1 cargo test --test integration -- --show-output

# Individual modules
OUTLAYER_LIVE_TESTS=1 cargo test --test integration -- projects --show-output
OUTLAYER_LIVE_TESTS=1 cargo test --test integration -- run --show-output
OUTLAYER_LIVE_TESTS=1 cargo test --test integration -- secrets --show-output
OUTLAYER_LIVE_TESTS=1 cargo test --test integration -- full_flow --show-output
```

`--show-output` prints test logs (mode, tx hashes, results). Use `--nocapture` to see logs even for passing tests in real-time.

## Documentation

Full documentation: [docs/CLI.md](https://github.com/out-layer/near-offshore/blob/main/docs/CLI.md)
