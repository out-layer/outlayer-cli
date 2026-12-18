use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::NetworkConfig;

pub struct ApiClient {
    client: reqwest::Client,
    base_url: String,
}

#[derive(Debug, Serialize)]
pub struct HttpsCallRequest {
    pub input: Value,
    #[serde(rename = "async")]
    pub is_async: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secrets_ref: Option<SecretsRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretsRef {
    pub profile: String,
    pub account_id: String,
}

#[derive(Debug, Deserialize)]
pub struct HttpsCallResponse {
    pub call_id: String,
    pub status: String,
    pub output: Option<Value>,
    pub error: Option<String>,
    pub compute_cost: Option<String>,
    #[allow(dead_code)]
    pub instructions: Option<u64>,
    pub time_ms: Option<u64>,
    pub poll_url: Option<String>,
    #[allow(dead_code)]
    pub attestation_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GetPubkeyRequest {
    pub accessor: Value,
    pub owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub secrets_json: String,
}

/// The secrets as the keystore checks them before they are sealed: the names,
/// each with an empty value. The keystore refuses a reserved name or a
/// `PROTECTED_` one and reads nothing else, so this request carries no value.
pub fn secret_names_only(secrets: &serde_json::Map<String, Value>) -> String {
    Value::Object(
        secrets
            .keys()
            .map(|name| (name.clone(), Value::String(String::new())))
            .collect(),
    )
    .to_string()
}

impl ApiClient {
    pub fn new(network: &NetworkConfig) -> Self {
        Self {
            client: reqwest::Client::new(),
            base_url: network.api_base_url.clone(),
        }
    }

    /// POST /call/{owner}/{project} — execute agent
    pub async fn call_project(
        &self,
        owner: &str,
        project: &str,
        payment_key: &str,
        body: &HttpsCallRequest,
        compute_limit: Option<u64>,
        deposit: Option<&str>,
    ) -> Result<HttpsCallResponse> {
        let url = format!("{}/call/{}/{}", self.base_url, owner, project);

        let mut req = self
            .client
            .post(&url)
            .header("X-Payment-Key", payment_key)
            .json(body);

        if let Some(limit) = compute_limit {
            req = req.header("X-Compute-Limit", limit.to_string());
        }
        if let Some(deposit) = deposit {
            req = req.header("X-Attached-Deposit", deposit);
        }

        let response = req.send().await.context("Failed to call project")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("API error ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse call response")
    }

    /// GET /calls/{call_id} — poll async call status
    pub async fn get_call_result(
        &self,
        call_id: &str,
        payment_key: &str,
    ) -> Result<HttpsCallResponse> {
        let url = format!("{}/calls/{}", self.base_url, call_id);

        let response = self
            .client
            .get(&url)
            .header("X-Payment-Key", payment_key)
            .send()
            .await
            .context("Failed to poll call status")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("API error ({status}): {text}");
        }

        response.json().await.context("Failed to parse call result")
    }

    /// GET /public/payment-keys/{owner}/{nonce}/balance
    pub async fn get_payment_key_balance(
        &self,
        owner: &str,
        nonce: u32,
    ) -> Result<PaymentKeyBalanceResponse> {
        let url = format!(
            "{}/public/payment-keys/{}/{}/balance",
            self.base_url, owner, nonce
        );

        let response = self.client.get(&url).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get balance ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse balance response")
    }

    /// GET /public/payment-keys/{owner}/{nonce}/usage
    pub async fn get_payment_key_usage(
        &self,
        owner: &str,
        nonce: u32,
        limit: i64,
        offset: i64,
    ) -> Result<PaymentKeyUsageResponse> {
        let url = format!(
            "{}/public/payment-keys/{}/{}/usage?limit={}&offset={}",
            self.base_url, owner, nonce, limit, offset
        );

        let response = self.client.get(&url).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get usage ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse usage response")
    }

    /// GET /public/project-earnings/{project_owner}
    pub async fn get_project_owner_earnings(
        &self,
        owner: &str,
    ) -> Result<ProjectOwnerEarningsResponse> {
        let url = format!("{}/public/project-earnings/{}", self.base_url, owner);

        let response = self.client.get(&url).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get earnings ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse earnings response")
    }

    /// GET /public/project-earnings/{project_owner}/history
    pub async fn get_earnings_history(
        &self,
        owner: &str,
        source: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<EarningsHistoryResponse> {
        let mut url = format!(
            "{}/public/project-earnings/{}/history?limit={}&offset={}",
            self.base_url, owner, limit, offset
        );
        if let Some(source) = source {
            url.push_str(&format!("&source={}", source));
        }

        let response = self.client.get(&url).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get earnings history ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse earnings history")
    }

    /// POST /secrets/add_generated_secret — generate PROTECTED_* in TEE.
    ///
    /// `vault_id` is forwarded as `X-Customer-Vault`, as for the public key:
    /// what is generated joins the row under the master its manual part was
    /// sealed to.
    pub async fn add_generated_secret(
        &self,
        req: &Value,
        vault_id: Option<&str>,
    ) -> Result<AddGeneratedSecretResponse> {
        let url = format!("{}/secrets/add_generated_secret", self.base_url);

        let mut request = self.client.post(&url).json(req);
        if let Some(vault) = vault_id {
            request = request.header("X-Customer-Vault", vault);
        }
        let response = request
            .send()
            .await
            .context("Failed to call add_generated_secret")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to generate secrets ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse add_generated_secret response")
    }

    /// POST /secrets/update_user_secrets — merge/update secrets with NEP-413 auth
    pub async fn update_user_secrets(
        &self,
        payload: &Value,
    ) -> Result<UpdateUserSecretsResponse> {
        let url = format!("{}/secrets/update_user_secrets", self.base_url);

        let response = self
            .client
            .post(&url)
            .json(payload)
            .send()
            .await
            .context("Failed to call update_user_secrets")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to update secrets ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse update_user_secrets response")
    }

    /// POST /secrets/pubkey — get keystore pubkey for encryption.
    ///
    /// `vault_id`, when set, MUST be forwarded to the keystore as
    /// `X-Customer-Vault` so the returned pubkey is derived from the
    /// per-vault master (not the operator default master). Skipping
    /// it produces silent corruption: ciphertext encrypted with the
    /// default-master pubkey is later stored on chain with
    /// `vault_id: ...` binding, the worker derives the vault master
    /// for decrypt, the bytes don't decrypt, the env var is never
    /// injected and the agent reports the secret as missing.
    pub async fn get_secrets_pubkey(
        &self,
        request: &GetPubkeyRequest,
        vault_id: Option<&str>,
    ) -> Result<SecretsPubkey> {
        let url = format!("{}/secrets/pubkey", self.base_url);

        let mut req = self.client.post(&url).json(request);
        if let Some(vid) = vault_id {
            req = req.header("X-Customer-Vault", vid);
        }
        let response = req
            .send()
            .await
            .context("Failed to get secrets pubkey")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get pubkey ({status}): {text}");
        }

        #[derive(Deserialize)]
        struct PubkeyResponse {
            pubkey: String,
            #[serde(default)]
            accessor: Option<PubkeyAccessor>,
        }

        /// Only the field this needs: what the coordinator made of the repo.
        ///
        /// Read tolerantly — an accessor that is not a repository has no such
        /// field. The cost of that tolerance is that a REMOVED field looks
        /// exactly like a non-repository accessor: normalisation would switch
        /// itself off and secrets would go back to being stored under whatever
        /// the user typed, with nothing failing. The field is marked
        /// accordingly on the answering side (`PubkeyResponseAccessor`); if it
        /// ever has to change, this is the other half that must change with it.
        #[derive(Deserialize)]
        struct PubkeyAccessor {
            #[serde(default)]
            repo_normalized: Option<String>,
        }

        let resp: PubkeyResponse = response
            .json()
            .await
            .context("Failed to parse pubkey response")?;

        Ok(SecretsPubkey {
            pubkey: resp.pubkey,
            repo_normalized: resp.accessor.and_then(|a| a.repo_normalized),
        })
    }

    // ── Payment Check Methods ──────────────────────────────────────────

    /// POST /wallet/v1/payment-check/create
    pub async fn create_payment_check(
        &self,
        api_key: &str,
        token: &str,
        amount: &str,
        memo: Option<&str>,
        expires_in: Option<u64>,
    ) -> Result<PaymentCheckCreateResponse> {
        let url = format!("{}/wallet/v1/payment-check/create", self.base_url);

        let mut body = serde_json::json!({
            "token": token,
            "amount": amount,
        });
        if let Some(memo) = memo {
            body["memo"] = serde_json::Value::String(memo.to_string());
        }
        if let Some(expires_in) = expires_in {
            body["expires_in"] = serde_json::Value::Number(expires_in.into());
        }

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(&body)
            .send()
            .await
            .context("Failed to create payment check")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create payment check ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse create check response")
    }

    /// POST /wallet/v1/payment-check/batch-create
    pub async fn batch_create_payment_checks(
        &self,
        api_key: &str,
        checks: &[serde_json::Value],
    ) -> Result<PaymentCheckBatchCreateResponse> {
        let url = format!("{}/wallet/v1/payment-check/batch-create", self.base_url);

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(&serde_json::json!({ "checks": checks }))
            .send()
            .await
            .context("Failed to batch create payment checks")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to batch create checks ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse batch create response")
    }

    /// POST /wallet/v1/payment-check/claim
    pub async fn claim_payment_check(
        &self,
        api_key: &str,
        check_key: &str,
        amount: Option<&str>,
    ) -> Result<PaymentCheckClaimResponse> {
        let url = format!("{}/wallet/v1/payment-check/claim", self.base_url);

        let mut body = serde_json::json!({ "check_key": check_key });
        if let Some(amount) = amount {
            body["amount"] = serde_json::Value::String(amount.to_string());
        }

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(&body)
            .send()
            .await
            .context("Failed to claim payment check")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to claim check ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse claim response")
    }

    /// POST /wallet/v1/payment-check/reclaim
    pub async fn reclaim_payment_check(
        &self,
        api_key: &str,
        check_id: &str,
        amount: Option<&str>,
    ) -> Result<PaymentCheckReclaimResponse> {
        let url = format!("{}/wallet/v1/payment-check/reclaim", self.base_url);

        let mut body = serde_json::json!({ "check_id": check_id });
        if let Some(amount) = amount {
            body["amount"] = serde_json::Value::String(amount.to_string());
        }

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(&body)
            .send()
            .await
            .context("Failed to reclaim payment check")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to reclaim check ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse reclaim response")
    }

    /// GET /wallet/v1/payment-check/status?check_id=...
    pub async fn get_payment_check_status(
        &self,
        api_key: &str,
        check_id: &str,
    ) -> Result<PaymentCheckStatusResponse> {
        let url = format!(
            "{}/wallet/v1/payment-check/status?check_id={}",
            self.base_url, check_id
        );

        let response = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .send()
            .await
            .context("Failed to get check status")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get check status ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse check status response")
    }

    /// GET /wallet/v1/payment-check/list
    pub async fn list_payment_checks(
        &self,
        api_key: &str,
        status_filter: Option<&str>,
        limit: i64,
    ) -> Result<PaymentCheckListResponse> {
        let mut url = format!(
            "{}/wallet/v1/payment-check/list?limit={}",
            self.base_url, limit
        );
        if let Some(status) = status_filter {
            url.push_str(&format!("&status={}", status));
        }

        let response = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .send()
            .await
            .context("Failed to list payment checks")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to list checks ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse check list response")
    }

    /// POST /wallet/v1/sign-message — NEP-413 message signing for external auth
    pub async fn sign_message(
        &self,
        api_key: &str,
        message: &str,
        recipient: &str,
        nonce: Option<&str>,
    ) -> Result<SignMessageResponse> {
        let url = format!("{}/wallet/v1/sign-message", self.base_url);

        let mut body = serde_json::json!({
            "message": message,
            "recipient": recipient,
        });
        if let Some(nonce) = nonce {
            body["nonce"] = serde_json::Value::String(nonce.to_string());
        }

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(&body)
            .send()
            .await
            .context("Failed to sign message")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to sign message ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse sign message response")
    }

    /// POST /wallet/v1/payment-key/top-up — the wallet puts `amount_usdc` dollars of
    /// the stablecoin on its own key `nonce`. The coordinator builds and signs the
    /// deposit, under the wallet's `rules.execution_deposits`. Returns the deposit's
    /// transaction hash.
    pub async fn wallet_top_up_payment_key(&self, wallet_key: &str, nonce: u32, amount_usdc: &str) -> Result<String> {
        let url = format!("{}/wallet/v1/payment-key/top-up", self.base_url);
        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", wallet_key))
            .json(&serde_json::json!({ "nonce": nonce, "amount_usdc": amount_usdc }))
            .send()
            .await
            .context("Failed to call wallet API")?;
        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Top-up failed ({status}): {text}");
        }
        let body: serde_json::Value = response.json().await.context("Failed to parse top-up response")?;
        body["top_up_tx"]
            .as_str()
            .map(str::to_string)
            .context("the top-up response names no transaction")
    }

    /// POST /wallet/v1/call — sign and send a NEAR function call via custody wallet
    pub async fn wallet_call(
        &self,
        wallet_key: &str,
        receiver_id: &str,
        method_name: &str,
        args: serde_json::Value,
        gas: u64,
        deposit: u128,
    ) -> Result<WalletCallResponse> {
        let url = format!("{}/wallet/v1/call", self.base_url);

        let body = serde_json::json!({
            "receiver_id": receiver_id,
            "method_name": method_name,
            "args": args,
            "gas": gas.to_string(),
            "deposit": deposit.to_string(),
        });

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", wallet_key))
            .json(&body)
            .send()
            .await
            .context("Failed to call wallet API")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Wallet call failed ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse wallet call response")
    }

    /// POST /wallet/v1/call with raw (Borsh) args as base64.
    ///
    /// An `onchain_tx_failed` error (HTTP 422) means the tx was broadcast and
    /// is on chain, but its execution reverted. It is returned as
    /// `Ok(status: "failed")` with the real `tx_hash` instead of `Err`, so
    /// callers can decide whether the revert matters (FastFS uploads revert
    /// by design) and never re-broadcast an already-recorded transaction.
    pub async fn wallet_call_raw(
        &self,
        wallet_key: &str,
        receiver_id: &str,
        method_name: &str,
        args_raw: &[u8],
        gas: u64,
        deposit: u128,
    ) -> Result<WalletCallResponse> {
        let url = format!("{}/wallet/v1/call", self.base_url);

        use base64::Engine;
        let args_b64 = base64::engine::general_purpose::STANDARD.encode(args_raw);

        let body = serde_json::json!({
            "receiver_id": receiver_id,
            "method_name": method_name,
            "args_base64": args_b64,
            "gas": gas.to_string(),
            "deposit": deposit.to_string(),
        });

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", wallet_key))
            .json(&body)
            .send()
            .await
            .context("Failed to call wallet API")?;

        let status = response.status();
        let text = response.text().await.unwrap_or_default();

        if !status.is_success() {
            if let Ok(err) = serde_json::from_str::<Value>(&text) {
                if err.get("error").and_then(|v| v.as_str()) == Some("onchain_tx_failed") {
                    return Ok(WalletCallResponse {
                        request_id: String::new(),
                        status: "failed".to_string(),
                        tx_hash: err
                            .get("tx_hash")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(String::from),
                        result: err.get("failure").cloned(),
                        approval_id: None,
                        poll_url: None,
                    });
                }
            }
            anyhow::bail!("Wallet call failed ({status}): {text}");
        }

        serde_json::from_str(&text).context("Failed to parse wallet call response")
    }

    /// One call of the wallet-contract setup routes (`/wallet/v1/contract/…`)
    /// with the wallet's API key. A status that is not a success is an
    /// [`ApiRefusal`], so a caller can tell a refusal from a failure to ask.
    async fn wallet_contract_route<T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        wallet_key: &str,
        body: Option<Value>,
    ) -> Result<T> {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base_url))
            .header("Authorization", format!("Bearer {wallet_key}"));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.with_context(|| format!("Failed to call {path}"))?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ApiRefusal { status: status.as_u16(), path: path.to_string(), body: text }.into());
        }
        serde_json::from_str(&text).with_context(|| format!("Failed to parse the answer of {path}"))
    }

    /// POST /wallet/v1/contract/setup — open the setup of this wallet's
    /// wallet contract for the one-time key `recipient_public_key` (base64).
    pub async fn open_wallet_contract_setup(
        &self,
        wallet_key: &str,
        recipient_public_key: &str,
    ) -> Result<OpenedWalletContractSetup> {
        self.wallet_contract_route(
            reqwest::Method::POST,
            "/wallet/v1/contract/setup",
            wallet_key,
            Some(serde_json::json!({ "recipient_public_key": recipient_public_key })),
        )
        .await
    }

    /// GET /wallet/v1/contract/setup — where the setup stands.
    pub async fn get_wallet_contract_setup(&self, wallet_key: &str) -> Result<WalletContractSetup> {
        self.wallet_contract_route(reqwest::Method::GET, "/wallet/v1/contract/setup", wallet_key, None).await
    }

    /// POST /wallet/v1/contract/setup/collected — the agent stored its key.
    pub async fn mark_wallet_contract_setup_collected(&self, wallet_key: &str) -> Result<WalletContractSetup> {
        self.wallet_contract_route(
            reqwest::Method::POST,
            "/wallet/v1/contract/setup/collected",
            wallet_key,
            None,
        )
        .await
    }

    /// GET /wallet/v1/contract/key — the keystore's statement of the TEE's key.
    pub async fn get_wallet_contract_key<T: serde::de::DeserializeOwned>(&self, wallet_key: &str) -> Result<T> {
        self.wallet_contract_route(reqwest::Method::GET, "/wallet/v1/contract/key", wallet_key, None).await
    }

    /// POST /wallet/v1/payment-check/peek
    pub async fn peek_payment_check(
        &self,
        api_key: &str,
        check_key: &str,
    ) -> Result<PaymentCheckPeekResponse> {
        let url = format!("{}/wallet/v1/payment-check/peek", self.base_url);

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(&serde_json::json!({ "check_key": check_key }))
            .send()
            .await
            .context("Failed to peek payment check")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to peek check ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse peek response")
    }

    // ── A secret left for an agent ─────────────────────────────────────

    /// `GET /wallet/v1/agent-secret/pubkey` — the key to seal a secret
    /// for this agent, plus the name it will be stored under.
    ///
    /// The key is fetched under the caller's own authentication rather
    /// than accepted as an argument. A key handed in from outside is a
    /// key nobody checked: sealing a live credential to it hands the
    /// credential to whoever produced it, and nothing later in the flow
    /// would notice, because ciphertext is ciphertext.
    pub async fn agent_secret_pubkey(
        &self,
        wallet_key: &str,
        scope: &AgentSecretScope,
    ) -> Result<AgentSecretPubkey> {
        let url = format!("{}/wallet/v1/agent-secret/pubkey", self.base_url);

        let response = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", wallet_key))
            .query(&[scope.query_pair()])
            .send()
            .await
            .context("Failed to get the agent secret pubkey")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get the agent secret pubkey ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse the agent secret pubkey response")
    }

    /// `POST /wallet/v1/sponsorship` — redeem a sponsor code for the wallet
    /// `wallet_key` runs. `held_key` is the wallet's nonce-0 key when it was
    /// issued at random: sent as `X-Payment-Key`, it proves the caller holds it.
    pub async fn redeem_sponsor_code(
        &self,
        wallet_key: &str,
        code: &str,
        held_key: Option<&str>,
    ) -> Result<(reqwest::StatusCode, serde_json::Value)> {
        let mut request = self
            .client
            .post(format!("{}/wallet/v1/sponsorship", self.base_url))
            .json(&serde_json::json!({ "code": code }));
        if let Some(held) = held_key {
            request = request.header("X-Payment-Key", held);
        }
        Self::wallet_json(request, wallet_key).await
    }

    /// `GET /wallet/v1/payment-key` — the wallet's nonce-0 key, read again.
    pub async fn get_nonce0_payment_key(
        &self,
        wallet_key: &str,
    ) -> Result<(reqwest::StatusCode, serde_json::Value)> {
        let request = self.client.get(format!("{}/wallet/v1/payment-key", self.base_url));
        Self::wallet_json(request, wallet_key).await
    }

    /// Send `request` as the wallet `wallet_key` runs and answer the status
    /// with the JSON body whatever the status, so the caller reads `reason`
    /// off a refusal.
    async fn wallet_json(
        request: reqwest::RequestBuilder,
        wallet_key: &str,
    ) -> Result<(reqwest::StatusCode, serde_json::Value)> {
        let response = request
            .header("Authorization", format!("Bearer {}", wallet_key))
            .send()
            .await
            .context("Failed to reach the coordinator")?;
        let status = response.status();
        let body = response.json().await.unwrap_or(serde_json::Value::Null);
        Ok((status, body))
    }

    /// `POST /wallet/v1/agent-secret` — store it, with the agent's own
    /// wallet paying the storage deposit.
    pub async fn store_agent_secret(
        &self,
        wallet_key: &str,
        scope: &AgentSecretScope,
        encrypted_secrets_base64: &str,
    ) -> Result<StoredAgentSecret> {
        let url = format!("{}/wallet/v1/agent-secret", self.base_url);

        let mut body = scope.body_fields();
        body["encrypted_secrets_base64"] = serde_json::json!(encrypted_secrets_base64);

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", wallet_key))
            .json(&body)
            .send()
            .await
            .context("Failed to store the agent secret")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to store the agent secret ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse the store response")
    }

    /// `POST /wallet/v1/agent-secret/prepare` — the same store, as a
    /// call for `payer` to send and pay for.
    ///
    /// What comes back is signed by the agent's wallet but addressed by
    /// us: validate it before signing anything (see
    /// `commands::secrets::check_prepared_agent_secret`).
    pub async fn prepare_agent_secret(
        &self,
        wallet_key: &str,
        scope: &AgentSecretScope,
        encrypted_secrets_base64: &str,
        payer: &str,
    ) -> Result<PreparedAgentSecret> {
        let url = format!("{}/wallet/v1/agent-secret/prepare", self.base_url);

        let mut body = scope.body_fields();
        body["encrypted_secrets_base64"] = serde_json::json!(encrypted_secrets_base64);
        body["payer"] = serde_json::json!(payer);

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", wallet_key))
            .json(&body)
            .send()
            .await
            .context("Failed to prepare the agent secret call")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to prepare the agent secret call ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse the prepared call")
    }

    /// `POST /wallet/v1/agent-secret/delete/prepare` — the removal, as a
    /// call for `payer` to send and pay the gas for. The storage deposit
    /// returns to the agent's account, not to `payer`.
    ///
    /// Checked before signing exactly as the store is, and for a sharper
    /// reason: a delete is irreversible, and the arguments arrive over
    /// the same wire as the signature that makes them valid.
    pub async fn prepare_agent_secret_delete(
        &self,
        wallet_key: &str,
        scope: &AgentSecretScope,
        payer: &str,
    ) -> Result<PreparedAgentSecretDelete> {
        let url = format!("{}/wallet/v1/agent-secret/delete/prepare", self.base_url);

        let mut body = scope.body_fields();
        body["payer"] = serde_json::json!(payer);

        let response = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", wallet_key))
            .json(&body)
            .send()
            .await
            .context("Failed to prepare the agent secret delete")?;

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("Failed to prepare the agent secret delete ({status}): {text}");
        }

        response
            .json()
            .await
            .context("Failed to parse the prepared delete call")
    }

    // ── Vault init helpers ─────────────────────────────────────────────

    /// `POST /customer/derive-tee-key` — fetch the deterministic TEE
    /// public key the customer must install on their vault during the
    /// atomic deploy. No auth (IP-rate-limited on the coordinator).
    pub async fn derive_vault_tee_key(&self, vault_account_id: &str) -> Result<String> {
        let url = format!("{}/customer/derive-tee-key", self.base_url);
        let response = self
            .client
            .post(&url)
            .json(&serde_json::json!({ "vault_account_id": vault_account_id }))
            .send()
            .await
            .context("Failed to call /customer/derive-tee-key")?;
        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("derive-tee-key failed ({status}): {text}");
        }
        #[derive(Deserialize)]
        struct Resp {
            public_key: String,
        }
        let resp: Resp = response
            .json()
            .await
            .context("Failed to parse derive-tee-key response")?;
        Ok(resp.public_key)
    }

    /// `POST /customer/sign-verification` — drive
    /// `/sign-vault-verification` on the keystore. Idempotent;
    /// short-circuits if `is_vault_verified == true` already.
    pub async fn sign_vault_verification(
        &self,
        vault_account_id: &str,
    ) -> Result<SignVerificationResponse> {
        let url = format!("{}/customer/sign-verification", self.base_url);
        let response = self
            .client
            .post(&url)
            .json(&serde_json::json!({ "vault_account_id": vault_account_id }))
            .send()
            .await
            .context("Failed to call /customer/sign-verification")?;
        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!("sign-verification failed ({status}): {text}");
        }
        response
            .json()
            .await
            .context("Failed to parse sign-verification response")
    }

}

/// The API answered with a status that is not a success.
#[derive(Debug)]
pub struct ApiRefusal {
    pub status: u16,
    pub path: String,
    pub body: String,
}

impl ApiRefusal {
    /// A refusal of the request itself (4xx), which asking again does not change.
    pub fn is_of_the_request(&self) -> bool {
        (400..500).contains(&self.status)
    }
}

impl std::fmt::Display for ApiRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `escape_debug`: the body is the peer's text, shown and not obeyed
        write!(f, "{} answered {}: {}", self.path, self.status, self.body.escape_debug())
    }
}

impl std::error::Error for ApiRefusal {}

/// What `POST /wallet/v1/contract/setup` answers.
#[derive(Debug, Deserialize)]
pub struct OpenedWalletContractSetup {
    pub token: String,
    /// RFC 3339.
    pub expires_at: String,
}

/// What `GET /wallet/v1/contract/setup` answers.
#[derive(Debug, Clone, Deserialize)]
pub struct WalletContractSetup {
    pub wallet_id: String,
    pub done: bool,
    #[serde(default)]
    pub collected: bool,
    pub account_id: Option<String>,
    /// The agent's ML-DSA-65 public key, base64.
    pub agent_public_key: Option<String>,
    /// The owner's signature sealed to the setup's one-time key, base64.
    pub sealed_agent_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SignVerificationResponse {
    pub tx_hash: Option<String>,
    pub already_verified: bool,
}

// ── Response Types ─────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PaymentKeyBalanceResponse {
    pub owner: String,
    pub nonce: u32,
    pub initial_balance: String,
    pub spent: String,
    pub reserved: String,
    pub available: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PaymentKeyUsageResponse {
    pub usage: Vec<PaymentKeyUsageItem>,
    pub total: i64,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PaymentKeyUsageItem {
    pub call_id: String,
    pub project_id: String,
    pub compute_cost: String,
    pub attached_deposit: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct ProjectOwnerEarningsResponse {
    pub project_owner: String,
    pub balance: String,
    pub total_earned: String,
}

#[derive(Debug, Deserialize)]
pub struct EarningsHistoryResponse {
    pub earnings: Vec<EarningRecord>,
    pub total_count: i64,
}

#[derive(Debug, Deserialize)]
pub struct EarningRecord {
    pub project_id: String,
    pub amount: String,
    pub source: String,
    pub created_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct AddGeneratedSecretResponse {
    pub encrypted_data_base64: String,
    #[allow(dead_code)]
    pub all_keys: Vec<String>,
    /// The accessor as the keystore reads it — carrying `repo_normalized` for
    /// the same reason [`SecretsPubkey`] does. This flow never calls the pubkey
    /// endpoint when there is nothing to encrypt by hand, so it is the only
    /// place the normalised spelling can come from.
    #[serde(default)]
    pub accessor: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserSecretsResponse {
    pub encrypted_secrets_base64: String,
}

// ── Sign Message Response Type ────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct SignMessageResponse {
    pub account_id: String,
    /// Signature in NEAR format: "ed25519:<base58>"
    pub signature: String,
    /// Signature as raw base64 (NEP-413 standard)
    pub signature_base64: String,
    pub public_key: String,
    pub nonce: String,
}

// ── Wallet Call Response Type ─────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct WalletCallResponse {
    pub request_id: String,
    pub status: String,
    pub tx_hash: Option<String>,
    pub result: Option<serde_json::Value>,
    pub approval_id: Option<String>,
    /// Set with `status: "processing"`: where the request's outcome is read.
    #[serde(default)]
    pub poll_url: Option<String>,
}

// ── Payment Check Response Types ──────────────────────────────────────

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PaymentCheckCreateResponse {
    pub check_id: String,
    pub check_key: String,
    /// `unclaimed`, or `creating` while the funding transfer is unconfirmed.
    /// Absent from a coordinator that predates it.
    #[serde(default)]
    pub status: Option<String>,
    pub token: String,
    pub amount: String,
    pub memo: Option<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub poll_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PaymentCheckBatchCreateResponse {
    pub checks: Vec<PaymentCheckCreateResponse>,
    /// Why the batch stopped before its last check; the checks listed were created.
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PaymentCheckClaimResponse {
    #[serde(default)]
    pub request_id: Option<String>,
    /// The check's status after the claim, or `processing` while the transfer is
    /// unconfirmed (then `remaining` and `claimed_at` are absent).
    #[serde(default)]
    pub status: Option<String>,
    pub token: String,
    pub amount_claimed: String,
    #[serde(default)]
    pub remaining: Option<String>,
    pub memo: Option<String>,
    #[serde(default)]
    pub claimed_at: Option<String>,
    pub intent_hash: Option<String>,
    #[serde(default)]
    pub poll_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PaymentCheckReclaimResponse {
    #[serde(default)]
    pub request_id: Option<String>,
    /// As for a claim: the check's status after it, or `processing`.
    #[serde(default)]
    pub status: Option<String>,
    pub token: String,
    pub amount_reclaimed: String,
    #[serde(default)]
    pub remaining: Option<String>,
    #[serde(default)]
    pub reclaimed_at: Option<String>,
    pub intent_hash: Option<String>,
    #[serde(default)]
    pub poll_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PaymentCheckStatusResponse {
    pub check_id: String,
    pub token: String,
    pub amount: String,
    pub claimed_amount: String,
    pub reclaimed_amount: String,
    pub status: String,
    pub memo: Option<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub claimed_at: Option<String>,
    pub claimed_by: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PaymentCheckListResponse {
    pub checks: Vec<PaymentCheckStatusResponse>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PaymentCheckPeekResponse {
    pub token: String,
    pub balance: String,
    pub memo: Option<String>,
    pub status: String,
    pub expires_at: Option<String>,
}

/// What an agent's secret is stored against.
///
/// A project secret is readable by every version of that project; a
/// `wasm_hash` secret is readable only by that exact build. They seal to
/// DIFFERENT seeds, so the choice made when storing is the one that must
/// be made when reading — which is why it travels as one value rather
/// than as two optional strings that could both be set, or neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentSecretScope {
    Project(String),
    WasmHash(String),
}

impl AgentSecretScope {
    /// Exactly one of `--project` and `--wasm-hash`.
    pub fn from_flags(project: Option<String>, wasm_hash: Option<String>) -> Result<Self> {
        let project = project.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let hash = wasm_hash.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

        match (project, hash) {
            (Some(_), Some(_)) => anyhow::bail!(
                "Give either --project or --wasm-hash, not both. A secret is sealed to one \
                 scope, and the two seal it differently."
            ),
            (Some(p), None) => Ok(Self::Project(p)),
            // LOWER CASE: hex has two spellings and the chain stores one. A
            // hash pasted from a tool that shouts would otherwise seal the
            // secret to a seed nothing rebuilds.
            (None, Some(h)) => Ok(Self::WasmHash(h.to_lowercase())),
            (None, None) => anyhow::bail!(
                "--project or --wasm-hash is required: a secret is stored against the \
                 connector's project, or against one exact WASM hash."
            ),
        }
    }

    /// The seed the coordinator will name — `project:{id}:{agent}` or
    /// `wasm_hash:{hash}:{agent}`. Rebuilt here so that a key answered
    /// for a different secret is a refusal rather than a silent
    /// mis-seal.
    pub fn seed(&self, agent_account: &str) -> String {
        match self {
            Self::Project(project_id) => format!("project:{}:{}", project_id, agent_account),
            Self::WasmHash(hash) => format!("wasm_hash:{}:{}", hash, agent_account),
        }
    }

    /// The accessor the prepared call must carry, in the contract's own
    /// JSON. Anything else means the call stores somewhere we did not ask
    /// for.
    pub fn accessor_json(&self) -> Value {
        match self {
            Self::Project(project_id) => {
                serde_json::json!({ "Project": { "project_id": project_id } })
            }
            Self::WasmHash(hash) => serde_json::json!({ "WasmHash": { "hash": hash } }),
        }
    }

    /// As a query parameter for the pubkey endpoint.
    pub fn query_pair(&self) -> (&'static str, &str) {
        match self {
            Self::Project(project_id) => ("project_id", project_id.as_str()),
            Self::WasmHash(hash) => ("wasm_hash", hash.as_str()),
        }
    }

    /// As the body fields the POST endpoints take.
    pub fn body_fields(&self) -> Value {
        let (key, value) = self.query_pair();
        serde_json::json!({ key: value })
    }

    /// For a message a human reads.
    pub fn describe(&self) -> String {
        match self {
            Self::Project(project_id) => project_id.clone(),
            Self::WasmHash(hash) => format!("wasm {hash}"),
        }
    }
}

/// The answer to `/secrets/pubkey`: the key to encrypt to, and — for a
/// repository — the spelling the rest of the system uses.
///
/// **The normalised repo is not decoration.** The keystore normalises a
/// repository URL before it asks the CONTRACT for a secret
/// (`accessor_to_contract_json`), so a secret stored under the spelling a
/// person typed — `https://github.com/a/b`, `git@github.com:a/b` — is one the
/// reader never asks for. It stores, it encrypts to the right key, and it is
/// never found at run time. Taking the normalised form from this answer is how
/// the dashboard has always avoided that, and now how this does: one authority
/// for the rule, which lives in the keystore.
#[derive(Debug, Clone)]
pub struct SecretsPubkey {
    /// X25519 public key, hex. Encrypt-only.
    pub pubkey: String,
    /// The repository as the keystore spells it. `None` for the accessors that
    /// have nothing to normalise.
    pub repo_normalized: Option<String>,
}

/// What to seal a secret to, and the name it will be stored under.
#[derive(Debug, Deserialize)]
pub struct AgentSecretPubkey {
    /// X25519 public key, hex. Encrypt-only.
    pub pubkey: String,
    /// The seed the key belongs to. Returned so that a mismatch is
    /// visible instead of silent — see `check_agent_secret_pubkey`.
    pub seed: String,
    /// The agent's account: both the secret's name and its owner.
    pub agent_account: String,
}

#[derive(Debug, Deserialize)]
pub struct StoredAgentSecret {
    pub tx_hash: String,
    pub agent_account: String,
}

/// A `store_agent_secret` call, ready for the payer to send.
#[derive(Debug, Deserialize)]
pub struct PreparedAgentSecret {
    pub contract_id: String,
    pub method_name: String,
    /// Complete JSON arguments, including the agent wallet's signature.
    pub args: Value,
    /// Attached deposit in yoctoNEAR; the contract refunds the excess.
    pub deposit: String,
    pub gas: String,
    pub agent_account: String,
}

/// A `delete_agent_secret` call, ready for the payer to send.
///
/// No deposit: the method is not payable, and the storage stake travels
/// the other way — back to the agent's account.
#[derive(Debug, Deserialize)]
pub struct PreparedAgentSecretDelete {
    pub contract_id: String,
    pub method_name: String,
    /// Complete JSON arguments, including the agent wallet's signature.
    pub args: Value,
    pub gas: String,
    pub agent_account: String,
}

#[cfg(test)]
mod secret_names_only_tests {
    use super::*;

    #[test]
    fn keeps_every_name_and_drops_every_value() {
        let secrets: serde_json::Map<String, Value> =
            serde_json::from_str(r#"{"API_KEY":"sk-live-123","NESTED":{"a":1},"EMPTY":""}"#).unwrap();
        let sent: serde_json::Map<String, Value> = serde_json::from_str(&secret_names_only(&secrets)).unwrap();
        assert_eq!(sent.keys().collect::<Vec<_>>(), secrets.keys().collect::<Vec<_>>());
        assert!(sent.values().all(|v| v == &Value::String(String::new())));
        assert!(!secret_names_only(&secrets).contains("sk-live-123"));
    }
}

#[cfg(test)]
mod payment_check_tests {
    use super::*;

    /// A coordinator from before checks settled past their call answers
    /// without `status`; one after can answer `processing` without the
    /// settled-only fields. The CLI reads both.
    #[test]
    fn claim_answers_from_either_coordinator_parse() {
        let old: PaymentCheckClaimResponse = serde_json::from_str(
            r#"{"token":"t","amount_claimed":"5","remaining":"0","claimed_at":"2026-10-03T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(old.remaining.as_deref(), Some("0"));
        assert!(old.status.is_none());

        let pending: PaymentCheckClaimResponse = serde_json::from_str(
            r#"{"request_id":"r","status":"processing","token":"t","amount_claimed":"5","poll_url":"/wallet/v1/requests/r"}"#,
        )
        .unwrap();
        assert_eq!(pending.status.as_deref(), Some("processing"));
        assert!(pending.remaining.is_none() && pending.claimed_at.is_none());

        let pending: PaymentCheckReclaimResponse = serde_json::from_str(
            r#"{"request_id":"r","status":"processing","token":"t","amount_reclaimed":"5","poll_url":"/wallet/v1/requests/r"}"#,
        )
        .unwrap();
        assert!(pending.remaining.is_none() && pending.reclaimed_at.is_none());
    }

    #[test]
    fn a_check_still_being_funded_parses_with_its_key() {
        let created: PaymentCheckCreateResponse = serde_json::from_str(
            r#"{"check_id":"c","check_key":"k","status":"creating","token":"t","amount":"5","created_at":"x","poll_url":"/p"}"#,
        )
        .unwrap();
        assert_eq!((created.check_key.as_str(), created.status.as_deref()), ("k", Some("creating")));
        let batch: PaymentCheckBatchCreateResponse =
            serde_json::from_str(r#"{"checks":[],"error":"stopped at check 0"}"#).unwrap();
        assert!(batch.error.is_some());
    }
}
