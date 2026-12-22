use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TrapStats {
    pub rounds: u64,
    pub trx_earned: f64,
    pub usdt_deployed: f64,
    pub cost_trx_permission: f64,
    pub cost_trx_energy_stake: f64,
    pub cost_trx_fees: f64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct GeneratedWallet {
    pub address: String,
    pub private_key: String,
    pub mnemonic: String,
}

impl std::fmt::Debug for GeneratedWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedWallet")
            .field("address", &self.address)
            .field("private_key", &"[REDACTED]")
            .field("mnemonic", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImportCompromisedReq {
    pub mnemonic: String,
    #[serde(default = "default_wallet_index")]
    pub wallet_index: i64,
}

fn default_wallet_index() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImportedWalletInfo {
    pub address: String,
    pub wallet_index: u32,
    pub account_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SafeBalanceInfo {
    pub address: String,
    pub balance_trx: String,
    pub balance_usdt: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompromisedBalanceInfo {
    pub address: String,
    pub balance_trx: String,
    pub balance_usdt: f64,
    pub owner_keys: Vec<String>,
    pub permission_is_safe: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BalanceCheckData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safe: Option<SafeBalanceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromised: Option<CompromisedBalanceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TransferPermissionReq {
    #[serde(default = "default_fund_amount")]
    pub fund_amount: u64,
}

fn default_fund_amount() -> u64 {
    102
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BroadcastNodeResult {
    pub node: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fund: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TransferPermissionResp {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<BroadcastNodeResult>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StartTrapReq {
    #[serde(default = "default_usdt_amount")]
    pub usdt_amount: f64,
    #[serde(default = "default_cooldown")]
    pub cooldown: u64,
}

fn default_usdt_amount() -> f64 {
    10.0
}

fn default_cooldown() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActionResp {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DataResp<T> {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogsResp {
    pub ok: bool,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StateResp {
    pub ok: bool,
    pub safe_wallet: Option<String>,
    pub compromised_wallet: Option<String>,
    pub monitoring: bool,
    pub permission_transferred: bool,
    pub trap_running: bool,
    pub trap_stats: TrapStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostRpcReq {
    CheckBalance,
    TransferPermission {
        fund_amount: u64,
    },
    StartMonitor,
    StopMonitor,
    StartTrap {
        usdt_amount: f64,
        cooldown: u64,
    },
    StopTrap,
    GetLogs,
    GetState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostRpcResp {
    Ok,
    Balance {
        data: BalanceCheckData,
    },
    Transfer {
        resp: TransferPermissionResp,
    },
    Logs {
        logs: Vec<String>,
    },
    State {
        state: Box<StateResp>,
    },
    Err {
        code: u16,
        error: String,
    },
}
