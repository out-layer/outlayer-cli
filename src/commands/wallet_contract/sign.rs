//! What the agent's key signs for a move, and every reason it does not.
//!
//! The agent asked for an operation; the API answered with the wallet
//! contract's request and the TEE's half over it. The agent's half is the
//! last signature the request needs, so it is made only for a request the
//! agent can read as its own operation: of this wallet contract, on this
//! chain, exactly what the operation builds, still usable, and already signed
//! by the TEE key the contract holds. Nothing here reads a file, the chain or
//! a clock: the caller brings all of it.

use anyhow::{Context, Result};
use custody_core::{
    halves::{sign_half, verify_half, Half, KeyHashPair, Role},
    keys::{key_hash, public_key, Key},
    message::{Action, RequestMessage},
    moves::{self, Move},
    text,
};
use serde::Deserialize;

/// The Intents contract of a chain that has one.
fn intents_contract(chain_id: &str) -> Option<&'static str> {
    (chain_id == "mainnet").then_some("intents.near")
}

/// An operation the CLI signs for, in the words the agent asked for it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Transfer { to: String, amount: String },
    Call { to: String, method: String, args_base64: String, gas: String, deposit: String },
    IntentsTransfer { to: String, amount: String, token: String },
    Withdraw { to: String, amount: String, token: String },
}

/// What the agent posted to ask for an operation: its id and the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    pub id: String,
    pub operation: Operation,
}

impl Asked {
    /// From the body of `POST /wallet/contract/v1/operations`.
    pub(crate) fn parse(body: &str) -> Result<Self> {
        /// The body as the API takes it: these two fields and no other.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Body {
            id: String,
            op: serde_json::Value,
        }
        let Body { id, op } = serde_json::from_str(body).map_err(|e| {
            anyhow::anyhow!(
                "The operation file is not the body the operation was asked with, \
                 `{{\"id\": …, \"op\": …}}`: {e}"
            )
        })?;
        // The id's form is the API's; it is also printed and written down here.
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            anyhow::bail!("`id` of the operation is 1 to 64 characters of letters, digits, `-` and `_`: {id:?} is not");
        }
        if let Some(kind @ ("swap" | "cross_chain_withdraw")) = op.get("kind").and_then(|k| k.as_str()) {
            anyhow::bail!(
                "The CLI does not sign for a `{kind}`. Its request sends the input to a 1Click \
                 deposit address, and whether that address is the quote for this operation is read \
                 from 1Click, which the CLI does not do. Sign it with @outlayer/sdk"
            );
        }
        let operation = serde_json::from_value(op)
            .map_err(|e| anyhow::anyhow!("`op` is not an operation the CLI signs for: {e}"))?;
        Ok(Self { id, operation })
    }
}

fn units<T: std::str::FromStr>(field: &str, value: &str) -> Result<T> {
    text::decimal(value).with_context(|| format!("`{field}` of the operation is not a decimal number"))
}

/// The move `operation` is.
fn move_of(operation: &Operation) -> Result<Move> {
    Ok(match operation {
        Operation::Transfer { to, amount } => {
            Move::NearTransfer { to: to.clone(), amount: units("amount", amount)? }
        }
        Operation::Call { to, method, args_base64, gas, deposit } => {
            use base64::Engine;
            Move::Call {
                to: to.clone(),
                method: method.clone(),
                args: base64::engine::general_purpose::STANDARD
                    .decode(args_base64)
                    .ok()
                    .context("`args_base64` of the operation is not base64")?,
                gas: units("gas", gas)?,
                deposit: units("deposit", deposit)?,
            }
        }
        Operation::IntentsTransfer { to, amount, token } => Move::IntentsTransfer {
            to: to.clone(),
            token_id: token.clone(),
            amount: units("amount", amount)?,
        },
        Operation::Withdraw { to, amount, token } => Move::IntentsWithdraw {
            token: token
                .strip_prefix("nep141:")
                .context("`token` of a withdrawal is `nep141:<account>`")?
                .to_string(),
            to: to.clone(),
            amount: units("amount", amount)?,
        },
    })
}

/// A half, from the JSON the API carries it in (`tee_half` of an answer),
/// however a tool wrote that JSON out: with or without whitespace. The two
/// fields themselves have one spelling, standard base64 with padding.
pub(crate) fn parse_half(json: &str) -> Option<Half> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        public_key: String,
        signature: String,
    }
    let Fields { public_key, signature } = serde_json::from_str(json).ok()?;
    Half::from_json(&format!(r#"{{"public_key":"{public_key}","signature":"{signature}"}}"#))
}

/// What a request is signed against.
pub(crate) struct Signing<'a> {
    /// `mainnet` or `testnet`: the chain the CLI addresses.
    pub chain_id: &'a str,
    /// The agent's wallet contract.
    pub account: &'a str,
    /// The pair the wallet contract holds, read from the chain.
    pub pair: KeyHashPair,
    /// Nanoseconds since the Unix epoch, by this machine's clock.
    pub now_ns: u64,
}

/// The agent's half over `msg`, with `rnd` as the signature's randomness,
/// when `msg` is the request of `asked` from this wallet contract and the
/// TEE's half over it is the contract's TEE key's. Every other case is an
/// error that says which check did not hold, and nothing is signed.
pub(crate) fn agent_half(
    signing: &Signing<'_>,
    agent: &Key,
    asked: &Asked,
    msg: &RequestMessage,
    tee_half: &Half,
    rnd: &[u8; 32],
) -> Result<Half> {
    check(signing, agent, asked, msg, tee_half)?;
    Ok(sign_half(Role::Agent, agent, msg, rnd))
}

fn check(
    signing: &Signing<'_>,
    agent: &Key,
    asked: &Asked,
    msg: &RequestMessage,
    tee_half: &Half,
) -> Result<()> {
    let Signing { chain_id, account, pair, now_ns } = signing;
    if msg.signer_id != *account {
        anyhow::bail!(
            "The request is of the wallet contract {:?}, not of this agent's `{account}`. Not signed",
            msg.signer_id
        );
    }
    if msg.chain_id != *chain_id {
        anyhow::bail!(
            "The request is for the chain {:?}, and the CLI addresses `{chain_id}`. Not signed",
            msg.chain_id
        );
    }
    if key_hash(&public_key(agent)) != pair.agent {
        anyhow::bail!(
            "The key on this machine is not the agent's key of `{account}`: the contract holds the \
             hash {} for its agent. Not signed",
            hex::encode(pair.agent)
        );
    }

    let mv = move_of(&asked.operation).map_err(|e| anyhow::anyhow!("{e}. Not signed"))?;
    let intents = match (&mv, intents_contract(chain_id)) {
        (_, Some(intents)) => intents,
        (Move::IntentsTransfer { .. } | Move::IntentsWithdraw { .. }, None) => {
            anyhow::bail!("NEAR Intents is on mainnet only: `{chain_id}` has no such operation. Not signed")
        }
        // No move outside NEAR Intents reads the contract's name.
        (Move::NearTransfer { .. } | Move::Call { .. }, None) => "intents.near",
    };
    let built = moves::build(
        &mv,
        &moves::Context {
            chain_id: chain_id.to_string(),
            wallet_contract: account.to_string(),
            intents_contract: intents.to_string(),
            nonce: msg.nonce,
            created_at_ns: msg.created_at_ns,
        },
    )
    .map_err(|refusal| {
        // `escape_debug`: the refusal quotes a field of the operation file
        anyhow::anyhow!(
            "The operation `{}` builds no request: {}. Not signed",
            asked.id,
            refusal.to_string().escape_debug()
        )
    })?;
    if built != *msg {
        anyhow::bail!(
            "The request is not what the operation `{}` builds: it would do something else than \
             was asked. Not signed",
            asked.id
        );
    }

    // Made no later than now and still usable: a request dated ahead of this
    // clock is one somebody could hold and send later. The TEE dates a
    // request a minute back, so a clock up to a minute slow still signs.
    if msg.created_at_ns > *now_ns {
        anyhow::bail!(
            "The request is dated ahead of this machine's clock. If the clock is slow, set it and \
             ask for the operation again. Not signed"
        );
    }
    if *now_ns >= msg.created_at_ns.saturating_add(u64::from(custody_core::TIMEOUT_SECS) * 1_000_000_000) {
        anyhow::bail!(
            "The request is past use: a wallet contract takes one for {} seconds after it was \
             made. Ask for the operation again. Not signed",
            custody_core::TIMEOUT_SECS
        );
    }

    if !verify_half(Role::Tee, &pair.tee, msg, tee_half) {
        anyhow::bail!(
            "The TEE's half is not a signature over this request by the TEE key `{account}` \
             holds (hash {}). Not signed",
            hex::encode(pair.tee)
        );
    }
    Ok(())
}

/// The request as a person reads it, one field per line.
pub(crate) fn describe(msg: &RequestMessage) -> String {
    let mut lines = vec![
        format!("request hash:    {}", hex::encode(msg.hash())),
        format!("wallet contract: {:?}", msg.signer_id),
        format!("chain:           {:?}", msg.chain_id),
        format!("nonce:           {}", msg.nonce),
        format!("created at (ns): {}", msg.created_at_ns),
        format!("to:              {:?}", msg.promise.receiver_id),
    ];
    match &msg.promise.action {
        Action::Transfer { amount } => lines.push(format!("transfer:        {amount} yoctoNEAR")),
        Action::FunctionCall { function_name, args, deposit, gas } => {
            // `{:?}`: a control character in a name is shown, not obeyed
            lines.push(format!("call:            {function_name:?}"));
            lines.push(match std::str::from_utf8(args) {
                // `{:?}`: a control character in the arguments is shown, not obeyed
                Ok(text) => format!("arguments:       {text:?}"),
                Err(_) => format!("arguments (hex): {}", hex::encode(args)),
            });
            lines.push(format!("deposit:         {deposit} yoctoNEAR"));
            lines.push(format!("gas:             {gas}"));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use custody_core::{
        halves::DETERMINISTIC,
        keys::key,
        message::Promise,
    };
    use serde_json::Value;

    use super::*;

    const VECTOR: &str = include_str!("vectors/messages.json");
    const ACCOUNT: &str = "trader.alice.near";

    fn seed(vector: &Value, name: &str) -> [u8; 32] {
        text::hex(vector[name].as_str().unwrap()).unwrap()
    }

    struct Stand {
        agent: Key,
        tee: Key,
        pair: KeyHashPair,
        cases: Vec<(String, RequestMessage)>,
    }

    fn stand() -> Stand {
        let vector: Value = serde_json::from_str(VECTOR).unwrap();
        let (agent, tee) = (key(&seed(&vector, "agent_seed")), key(&seed(&vector, "tee_seed")));
        let pair = KeyHashPair::parse(vector["public_key"].as_str().unwrap()).unwrap();
        assert_eq!(pair, KeyHashPair::of(&public_key(&agent), &public_key(&tee)));
        let cases = vector["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| {
                let msg: RequestMessage = serde_json::from_value(case["message"].clone()).unwrap();
                assert_eq!(hex::encode(msg.hash()), case["hash"].as_str().unwrap());
                (case["name"].as_str().unwrap().to_string(), msg)
            })
            .collect();
        Stand { agent, tee, pair, cases }
    }

    /// The operation an agent asked for to get `msg`: the reverse of
    /// `move_of`, for the vector's messages.
    fn asked_for(msg: &RequestMessage) -> Asked {
        let args = |args: &[u8]| serde_json::from_slice::<Value>(args).unwrap();
        let op = match &msg.promise.action {
            Action::Transfer { amount } => serde_json::json!({
                "kind": "transfer", "to": msg.promise.receiver_id, "amount": amount.to_string(),
            }),
            Action::FunctionCall { function_name, args: bytes, .. }
                if msg.promise.receiver_id == "intents.near" && function_name == "mt_transfer" =>
            {
                let a = args(bytes);
                serde_json::json!({
                    "kind": "intents_transfer", "to": a["receiver_id"], "amount": a["amount"], "token": a["token_id"],
                })
            }
            Action::FunctionCall { function_name, args: bytes, .. }
                if msg.promise.receiver_id == "intents.near" && function_name == "ft_withdraw" =>
            {
                let a = args(bytes);
                serde_json::json!({
                    "kind": "withdraw", "to": a["receiver_id"], "amount": a["amount"],
                    "token": format!("nep141:{}", a["token"].as_str().unwrap()),
                })
            }
            Action::FunctionCall { function_name, args, deposit, gas } => {
                use base64::Engine;
                serde_json::json!({
                    "kind": "call", "to": msg.promise.receiver_id, "method": function_name,
                    "args_base64": base64::engine::general_purpose::STANDARD.encode(args),
                    "gas": gas.to_string(), "deposit": deposit.to_string(),
                })
            }
        };
        Asked::parse(&serde_json::json!({ "id": "op-1", "op": op }).to_string()).unwrap()
    }

    fn signing<'a>(stand: &Stand, msg: &RequestMessage) -> Signing<'a> {
        Signing { chain_id: "mainnet", account: ACCOUNT, pair: stand.pair, now_ns: msg.created_at_ns + 1 }
    }

    /// Why no half was signed: every refusal of `agent_half` says so in its
    /// last words.
    fn refusal(result: Result<Half>) -> String {
        match result {
            Ok(_) => panic!("a half was signed"),
            Err(e) => {
                let e = e.to_string();
                assert!(e.ends_with("Not signed"), "{e}");
                e
            }
        }
    }

    /// The vector is custody-core's own, byte for byte.
    #[test]
    fn the_vector_is_custody_cores() {
        use sha2::{Digest, Sha256};
        assert_eq!(
            hex::encode(Sha256::digest(VECTOR)),
            "1d572ae0dbe735d7eeca74d34552a4ba6dff2e647c30f46c135bd3a3306d4671"
        );
    }

    /// Every message of the vector is signed for the operation that builds
    /// it, and the half is the vector's: the wallet contract takes the proof
    /// made of it and the TEE's.
    #[test]
    fn every_vector_message_is_signed_for_its_operation() {
        use sha2::{Digest, Sha256};
        let stand = stand();
        let vector: Value = serde_json::from_str(VECTOR).unwrap();
        assert!(stand.cases.len() >= 4);
        for (i, (name, msg)) in stand.cases.iter().enumerate() {
            let tee_half = sign_half(Role::Tee, &stand.tee, msg, &DETERMINISTIC);
            let half =
                agent_half(&signing(&stand, msg), &stand.agent, &asked_for(msg), msg, &tee_half, &DETERMINISTIC)
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                hex::encode(Sha256::digest(half.signature)),
                vector["cases"][i]["agent_signature_sha256"].as_str().unwrap(),
                "{name}"
            );
            assert!(stand.pair.verify(msg, &custody_core::halves::proof(&half, &tee_half)), "{name}");

            // production signs hedged: another signature, the same verdict
            let hedged =
                agent_half(&signing(&stand, msg), &stand.agent, &asked_for(msg), msg, &tee_half, &[9; 32]).unwrap();
            assert_ne!(hedged.signature, half.signature);
            assert!(verify_half(Role::Agent, &stand.pair.agent, msg, &hedged));
        }
    }

    fn transfer(stand: &Stand) -> (RequestMessage, Half) {
        let msg = stand.cases.iter().find(|(_, m)| matches!(m.promise.action, Action::Transfer { .. })).unwrap().1.clone();
        let tee_half = sign_half(Role::Tee, &stand.tee, &msg, &DETERMINISTIC);
        (msg, tee_half)
    }

    #[test]
    fn a_request_of_another_wallet_contract_is_refused() {
        let stand = stand();
        let (msg, tee_half) = transfer(&stand);
        let mut other = signing(&stand, &msg);
        other.account = "other.alice.near";
        let e = refusal(agent_half(&other, &stand.agent, &asked_for(&msg), &msg, &tee_half, &DETERMINISTIC));
        assert!(e.contains(r#"of the wallet contract "trader.alice.near", not of this agent's `other.alice.near`"#), "{e}");
    }

    #[test]
    fn a_request_for_another_chain_is_refused() {
        let stand = stand();
        let (msg, tee_half) = transfer(&stand);
        let mut testnet = signing(&stand, &msg);
        testnet.chain_id = "testnet";
        let e = refusal(agent_half(&testnet, &stand.agent, &asked_for(&msg), &msg, &tee_half, &DETERMINISTIC));
        assert!(e.contains(r#"for the chain "mainnet""#), "{e}");
    }

    #[test]
    fn a_request_past_use_or_dated_ahead_is_refused() {
        let stand = stand();
        let (msg, tee_half) = transfer(&stand);
        let at = |now_ns: u64| {
            let mut signing = signing(&stand, &msg);
            signing.now_ns = now_ns;
            agent_half(&signing, &stand.agent, &asked_for(&msg), &msg, &tee_half, &DETERMINISTIC)
        };
        let second = 1_000_000_000;
        let timeout = u64::from(custody_core::TIMEOUT_SECS) * second;

        at(msg.created_at_ns).unwrap();
        at(msg.created_at_ns + timeout - 1).unwrap();
        assert!(refusal(at(msg.created_at_ns + timeout)).contains("past use"));

        // made no later than now: one nanosecond ahead is ahead
        assert!(refusal(at(msg.created_at_ns - 1)).contains("ahead"));
        assert!(refusal(at(msg.created_at_ns - 60 * second)).contains("ahead"));
    }

    /// A request that is not the operation: another receiver, another
    /// amount, another action, a call in place of a transfer.
    #[test]
    fn a_request_that_is_not_the_operation_is_refused() {
        let stand = stand();
        let (msg, _) = transfer(&stand);
        let asked = asked_for(&msg);
        let mut changed = vec![];

        let mut m = msg.clone();
        m.promise.receiver_id = "mallory.near".to_string();
        changed.push(m);

        let mut m = msg.clone();
        m.promise.action = Action::Transfer { amount: 6 };
        changed.push(m);

        let mut m = msg.clone();
        m.promise.action = Action::FunctionCall {
            function_name: "w_execute_extension".to_string(),
            args: b"{}".to_vec(),
            deposit: 5,
            gas: 30_000_000_000_000,
        };
        changed.push(m);

        for m in changed {
            // the TEE signed the changed request: the half is valid, the request is not the operation
            let tee_half = sign_half(Role::Tee, &stand.tee, &m, &DETERMINISTIC);
            let e = refusal(agent_half(&signing(&stand, &m), &stand.agent, &asked, &m, &tee_half, &DETERMINISTIC));
            assert!(e.contains("not what the operation `op-1` builds"), "{e}");
        }
    }

    /// Each field of each kind is held: an operation with one field changed
    /// does not build the request made for the original.
    #[test]
    fn every_field_of_an_operation_is_held() {
        let stand = stand();
        for (name, msg) in &stand.cases {
            let tee_half = sign_half(Role::Tee, &stand.tee, msg, &DETERMINISTIC);
            let asked = asked_for(msg);
            let op = match &asked.operation {
                Operation::Transfer { to, amount } => serde_json::json!({"kind":"transfer","to":to,"amount":amount}),
                Operation::Call { to, method, args_base64, gas, deposit } => serde_json::json!({
                    "kind":"call","to":to,"method":method,"args_base64":args_base64,"gas":gas,"deposit":deposit}),
                Operation::IntentsTransfer { to, amount, token } => {
                    serde_json::json!({"kind":"intents_transfer","to":to,"amount":amount,"token":token})
                }
                Operation::Withdraw { to, amount, token } => {
                    serde_json::json!({"kind":"withdraw","to":to,"amount":amount,"token":token})
                }
            };
            for (field, value) in op.as_object().unwrap() {
                if field == "kind" {
                    continue;
                }
                let other = match (field.as_str(), value.as_str().unwrap()) {
                    ("to", _) => "mallory.near".to_string(),
                    ("method", _) => "other_method".to_string(),
                    ("args_base64", _) => "eyJ5IjoyfQ==".to_string(),
                    ("token", token) => format!("{token}x"),
                    (_, number) => format!("{number}1"),
                };
                assert_ne!(other, value.as_str().unwrap(), "{name}, {field}");
                let mut changed = op.clone();
                changed[field] = Value::String(other);
                let asked = Asked::parse(&serde_json::json!({"id":"op-1","op":changed}).to_string()).unwrap();
                let e = refusal(agent_half(&signing(&stand, msg), &stand.agent, &asked, msg, &tee_half, &DETERMINISTIC));
                // the largest number with a digit added no longer fits its field
                assert!(e.contains("builds") || e.contains("not a decimal number"), "{name}, {field}: {e}");
            }
        }
    }

    /// A TEE half that verifies under its own key is refused when that key
    /// is not the one the contract holds; so is the agent's own half in the
    /// TEE's place, and a TEE half over another request.
    #[test]
    fn a_tee_half_under_another_hash_is_refused() {
        let stand = stand();
        let (msg, tee_half) = transfer(&stand);
        let asked = asked_for(&msg);
        let sign = |half: &Half| agent_half(&signing(&stand, &msg), &stand.agent, &asked, &msg, half, &DETERMINISTIC);

        let stranger = key(&[0x40; 32]);
        let strangers = sign_half(Role::Tee, &stranger, &msg, &DETERMINISTIC);
        assert!(verify_half(Role::Tee, &key_hash(&public_key(&stranger)), &msg, &strangers));
        assert!(refusal(sign(&strangers)).contains("The TEE's half is not"));

        assert!(refusal(sign(&sign_half(Role::Agent, &stand.agent, &msg, &DETERMINISTIC))).contains("The TEE's half is not"));
        assert!(refusal(sign(&sign_half(Role::Agent, &stand.tee, &msg, &DETERMINISTIC))).contains("The TEE's half is not"));

        let mut other = msg.clone();
        other.nonce += 1;
        assert!(refusal(sign(&sign_half(Role::Tee, &stand.tee, &other, &DETERMINISTIC))).contains("The TEE's half is not"));

        let mut broken = tee_half.clone();
        broken.signature[100] ^= 1;
        assert!(refusal(sign(&broken)).contains("The TEE's half is not"));
        sign(&tee_half).unwrap();
    }

    /// A key that is not the one the contract holds for its agent signs
    /// nothing: its half would be refused on chain.
    #[test]
    fn a_key_that_is_not_the_contracts_agent_key_is_refused() {
        let stand = stand();
        let (msg, tee_half) = transfer(&stand);
        let e = refusal(agent_half(
            &signing(&stand, &msg),
            &key(&[0x40; 32]),
            &asked_for(&msg),
            &msg,
            &tee_half,
            &DETERMINISTIC,
        ));
        assert!(e.contains("not the agent's key"), "{e}");
    }

    #[test]
    fn a_swap_and_a_cross_chain_withdrawal_are_refused() {
        for op in [
            serde_json::json!({"kind":"swap","token_in":"nep141:wrap.near","amount_in":"1","token_out":"nep141:usdt.tether-token.near","min_out":"1"}),
            serde_json::json!({"kind":"cross_chain_withdraw","to":"0xabc","amount":"1","token":"nep141:eth.omft.near","chain":"eth"}),
        ] {
            let kind = op["kind"].as_str().unwrap().to_string();
            let e = Asked::parse(&serde_json::json!({"id":"x","op":op}).to_string()).unwrap_err().to_string();
            assert!(e.contains(&format!("does not sign for a `{kind}`")), "{e}");
        }
    }

    #[test]
    fn a_body_that_is_not_an_operation_is_refused() {
        for body in [
            "",
            "[]",
            r#"{"op":{"kind":"transfer","to":"bob.near","amount":"5"}}"#,
            r#"{"id":"x"}"#,
            r#"{"id":"x","op":{"kind":"delete","beneficiary":"bob.near"}}"#,
            r#"{"id":"x","op":{"kind":"transfer","to":"bob.near","amount":"5","memo":"m"}}"#,
            r#"{"id":"x","op":{"kind":"transfer","to":"bob.near"}}"#,
            r#"{"id":7,"op":{"kind":"transfer","to":"bob.near","amount":"5"}}"#,
        ] {
            assert!(Asked::parse(body).is_err(), "{body}");
        }
    }

    /// The request `op` builds for the stand's wallet contract, with the TEE's
    /// half over it.
    fn request_of(stand: &Stand, op: Value) -> (RequestMessage, Half) {
        let asked = Asked::parse(&serde_json::json!({"id":"x","op":op}).to_string()).unwrap();
        let msg = moves::build(
            &move_of(&asked.operation).unwrap(),
            &moves::Context {
                chain_id: "mainnet".to_string(),
                wallet_contract: ACCOUNT.to_string(),
                intents_contract: "intents.near".to_string(),
                nonce: 7,
                created_at_ns: 1_800_000_000_000_000_000,
            },
        )
        .unwrap();
        let tee_half = sign_half(Role::Tee, &stand.tee, &msg, &DETERMINISTIC);
        (msg, tee_half)
    }

    /// An operation with a field in a form that is not the field's: each is
    /// held against the request its proper form builds, with a valid TEE half
    /// over it, and refused for that field. A number has one spelling, so one
    /// with a leading zero is refused, as the enclave refuses it.
    #[test]
    fn an_operation_with_a_field_in_another_form_is_refused_for_that_field() {
        let stand = stand();
        let transfer = serde_json::json!({"kind":"transfer","to":"bob.near","amount":"5"});
        let withdraw = serde_json::json!({"kind":"withdraw","to":"bob.near","amount":"5","token":"nep141:wrap.near"});
        let call = serde_json::json!({"kind":"call","to":"app.near","method":"m","args_base64":"e30=","gas":"30000000000000","deposit":"0"});
        let sign = |proper: &Value, op: Value| {
            let (msg, tee_half) = request_of(&stand, proper.clone());
            let asked = Asked::parse(&serde_json::json!({"id":"x","op":op}).to_string()).unwrap();
            agent_half(&signing(&stand, &msg), &stand.agent, &asked, &msg, &tee_half, &DETERMINISTIC)
        };
        let with = |proper: &Value, field: &str, value: &str| {
            let mut op = proper.clone();
            op[field] = Value::String(value.to_string());
            sign(proper, op)
        };

        // the proper forms themselves are signed
        for proper in [&transfer, &withdraw, &call] {
            sign(proper, proper.clone()).unwrap();
        }
        for (proper, field, value, why) in [
            (&transfer, "amount", "+5", "`amount` of the operation is not a decimal number"),
            (&transfer, "amount", "5.0", "`amount` of the operation is not a decimal number"),
            (&transfer, "amount", " 5", "`amount` of the operation is not a decimal number"),
            (&transfer, "amount", "05", "`amount` of the operation is not a decimal number"),
            (&transfer, "amount", "0", "the amount is zero"),
            (&transfer, "to", ACCOUNT, "does not send a request to itself"),
            (&transfer, "to", "Bob.near", "is not a NEAR account id"),
            (&withdraw, "token", "wrap.near", "`token` of a withdrawal is `nep141:<account>`"),
            (&call, "args_base64", "e30", "`args_base64` of the operation is not base64"),
            (&call, "gas", "999999999999999999999", "`gas` of the operation is not a decimal number"),
            (&call, "gas", "300000000000001", "a call can name at most"),
        ] {
            let e = refusal(with(proper, field, value));
            assert!(e.contains(why), "{field} = {value:?}: {e}");
        }

        // another amount in its proper form: the request of 5 is not what a transfer of 50 builds
        assert!(refusal(with(&transfer, "amount", "50")).contains("not what the operation `x` builds"));
    }

    /// The id has the API's form, and the body has the API's two fields.
    #[test]
    fn an_id_in_another_form_or_a_body_with_another_field_is_refused() {
        let op = r#"{"kind":"transfer","to":"bob.near","amount":"5"}"#;
        let long = "a".repeat(65);
        for id in ["", "a b", "a/b", "../x", "a\nb", "é", long.as_str()] {
            let body = serde_json::json!({"id": id, "op": serde_json::from_str::<Value>(op).unwrap()}).to_string();
            let e = Asked::parse(&body).unwrap_err().to_string();
            assert!(e.contains("1 to 64 characters"), "{id:?}: {e}");
        }
        for id in ["a", "pay-1", "A_b-9", &"a".repeat(64)] {
            Asked::parse(&format!(r#"{{"id":"{id}","op":{op}}}"#)).unwrap();
        }
        for body in [
            format!(r#"{{"id":"x","op":{op},"message":{{}}}}"#),
            format!(r#"{{"id":"x","id":"y","op":{op}}}"#),
            format!(r#"{{"id":"x","op":{op},"op":{op}}}"#),
        ] {
            let e = Asked::parse(&body).unwrap_err().to_string();
            assert!(e.contains("not the body the operation was asked with"), "{body}: {e}");
        }
    }

    /// On a chain with no NEAR Intents, a move inside it is refused; a
    /// transfer of NEAR is signed.
    #[test]
    fn testnet_signs_no_move_inside_near_intents() {
        let stand = stand();
        let on_testnet = |mut msg: RequestMessage| {
            msg.chain_id = "testnet".to_string();
            let tee_half = sign_half(Role::Tee, &stand.tee, &msg, &DETERMINISTIC);
            let mut signing = signing(&stand, &msg);
            signing.chain_id = "testnet";
            agent_half(&signing, &stand.agent, &asked_for(&msg), &msg, &tee_half, &DETERMINISTIC)
        };
        let mut intents = 0;
        for (name, msg) in &stand.cases {
            if msg.promise.receiver_id == "intents.near" {
                assert!(refusal(on_testnet(msg.clone())).contains("mainnet only"), "{name}");
                intents += 1;
            } else {
                on_testnet(msg.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
            }
        }
        assert!(intents >= 2);
    }

    /// A half is read from compact and from indented JSON, and from nothing
    /// that is not exactly a half.
    #[test]
    fn a_half_is_read_however_its_json_is_spaced() {
        let stand = stand();
        let (msg, half) = transfer(&stand);
        let compact = half.to_json();
        let value: Value = serde_json::from_str(&compact).unwrap();
        assert_eq!(parse_half(&compact).unwrap(), half);
        assert_eq!(parse_half(&serde_json::to_string_pretty(&value).unwrap()).unwrap(), half);
        assert_eq!(parse_half(&format!("{compact}\n")).unwrap(), half);
        assert!(verify_half(Role::Tee, &stand.pair.tee, &msg, &parse_half(&compact).unwrap()));

        let mut extra = value.clone();
        extra["note"] = Value::String("x".to_string());
        let mut url_safe = value.clone();
        url_safe["signature"] = Value::String(value["signature"].as_str().unwrap().replace('+', "-").replace('/', "_"));
        let mut short = value.clone();
        short["public_key"] = Value::String("AAAA".to_string());
        let mut quoted = value.clone();
        quoted["public_key"] = Value::String(format!("{}\"", &value["public_key"].as_str().unwrap()[1..]));
        for not_a_half in [extra, url_safe, short, quoted, Value::String(compact.clone()), Value::Null] {
            assert!(parse_half(&not_a_half.to_string()).is_none());
        }
        assert!(parse_half("").is_none());
    }

    #[test]
    fn a_request_is_described_with_its_hash_and_every_field() {
        let msg = RequestMessage {
            chain_id: "mainnet".to_string(),
            signer_id: ACCOUNT.to_string(),
            nonce: 7,
            created_at_ns: 1_800_000_000_000_000_000,
            promise: Promise {
                receiver_id: "app.near".to_string(),
                action: Action::FunctionCall {
                    function_name: "set".to_string(),
                    args: b"{\"a\":\"\x1b[2J\"}".to_vec(),
                    deposit: 1,
                    gas: 30_000_000_000_000,
                },
            },
        };
        let text = describe(&msg);
        let hash = hex::encode(msg.hash());
        for part in [hash.as_str(), ACCOUNT, "app.near", "set", "30000000000000", "nonce:           7"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains('\x1b'), "a control character is shown escaped");

        let mut named = msg.clone();
        named.signer_id = "a\nwallet contract: b".to_string();
        if let Action::FunctionCall { function_name, .. } = &mut named.promise.action {
            *function_name = "set\nto: mallory.near".to_string();
        }
        assert_eq!(describe(&named).lines().count(), describe(&msg).lines().count(), "no field adds a line");
    }
}
