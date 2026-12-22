use crate::db::HostDb;
use crate::egress::{tron_json_request, TRON_NODES};
use bip39::{Language, Mnemonic};
use easyreversesteal_local_shared::GeneratedWallet;
use hmac::{Hmac, Mac};
use k256::ecdsa::SigningKey;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{Scalar, SecretKey, U256};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest as Sha2Digest, Sha256, Sha512};
use sha3::Keccak256;

pub const USDT_CONTRACT: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
pub const SUN: u64 = 1_000_000;
pub const ENERGY_PER_USDT_TRANSFER: u64 = 65_000;
const ACTIVE_OPERATIONS_HEX: &str =
    "7fff1fc0033e0300000000000000000000000000000000000000000000000000";

type HmacSha512 = Hmac<Sha512>;

const HARDENED: u32 = 0x8000_0000;

#[derive(Clone)]
pub struct WalletSecret {
    pub address: String,
    pub private_key: String,
    pub account_path: String,
}

impl std::fmt::Debug for WalletSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletSecret")
            .field("address", &self.address)
            .field("private_key", &"[REDACTED]")
            .field("account_path", &self.account_path)
            .finish()
    }
}

fn derive_child_key(
    parent_key: &[u8; 32],
    parent_chain: &[u8; 32],
    index: u32,
) -> Result<([u8; 32], [u8; 32]), String> {
    let mut mac =
        HmacSha512::new_from_slice(parent_chain).map_err(|_| "HMAC 初始化失败".to_string())?;
    if index >= HARDENED {
        mac.update(&[0u8]);
        mac.update(parent_key);
    } else {
        let sk = SecretKey::from_slice(parent_key).map_err(|_| "无效的父私钥".to_string())?;
        let pk = sk.public_key();
        let compressed = pk.to_encoded_point(true);
        mac.update(compressed.as_bytes());
    }
    mac.update(&index.to_be_bytes());
    let output = mac.finalize().into_bytes();

    let mut il = [0u8; 32];
    let mut ir = [0u8; 32];
    il.copy_from_slice(&output[..32]);
    ir.copy_from_slice(&output[32..]);

    let il_uint = U256::from_be_slice(&il);
    let il_scalar = <Scalar as Reduce<U256>>::reduce(il_uint);
    if bool::from(il_scalar.is_zero()) {
        return Err("派生标量为零".to_string());
    }
    let parent_uint = U256::from_be_slice(parent_key);
    let parent_scalar = <Scalar as Reduce<U256>>::reduce(parent_uint);
    let child_scalar = il_scalar + parent_scalar;
    if bool::from(child_scalar.is_zero()) {
        return Err("派生子私钥为零".to_string());
    }
    let child_bytes: [u8; 32] = child_scalar.to_bytes().into();
    Ok((child_bytes, ir))
}

/// 根据 BIP39 助记词与 BIP44 路径 `m/44'/195'/0'/0/{wallet_index}` 派生 TRON 钱包。
pub fn derive_wallet_from_mnemonic(
    mnemonic_str: &str,
    wallet_index: u32,
) -> Result<WalletSecret, String> {
    let cleaned = mnemonic_str
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &cleaned)
        .map_err(|e| format!("助记词格式无效: {e}"))?;
    let seed = mnemonic.to_seed("");

    let mut mac =
        HmacSha512::new_from_slice(b"Bitcoin seed").map_err(|_| "HMAC 初始化失败".to_string())?;
    mac.update(&seed);
    let master = mac.finalize().into_bytes();

    let mut key = [0u8; 32];
    let mut chain = [0u8; 32];
    key.copy_from_slice(&master[..32]);
    chain.copy_from_slice(&master[32..]);

    let path = [
        44 | HARDENED,
        195 | HARDENED,
        HARDENED,
        0,
        wallet_index,
    ];
    for child in path {
        let (next_k, next_c) = derive_child_key(&key, &chain, child)?;
        key = next_k;
        chain = next_c;
    }

    let address = privkey_to_tron_address(&key)?;
    let account_path = format!("m/44'/195'/0'/0/{wallet_index}");
    Ok(WalletSecret {
        address,
        private_key: hex::encode(key),
        account_path,
    })
}

pub fn generate_new_wallet() -> Result<(GeneratedWallet, WalletSecret), String> {
    let mut entropy = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| format!("生成助记词失败: {e}"))?;
    let mnemonic_str = mnemonic.to_string();
    let secret = derive_wallet_from_mnemonic(&mnemonic_str, 0)?;
    let generated = GeneratedWallet {
        address: secret.address.clone(),
        private_key: secret.private_key.clone(),
        mnemonic: mnemonic_str,
    };
    Ok((generated, secret))
}

pub fn privkey_to_tron_address(privkey: &[u8; 32]) -> Result<String, String> {
    let sk = SecretKey::from_slice(privkey).map_err(|_| "无效的 secp256k1 私钥".to_string())?;
    let pk = sk.public_key();
    let uncompressed = pk.to_encoded_point(false);
    let pub_bytes = uncompressed.as_bytes();
    if pub_bytes.len() != 65 {
        return Err("公钥编码长度异常".to_string());
    }
    let hash = Keccak256::digest(&pub_bytes[1..]);
    let mut addr21 = [0u8; 21];
    addr21[0] = 0x41;
    addr21[1..].copy_from_slice(&hash[12..]);
    Ok(encode_base58check(&addr21))
}

pub fn encode_base58check(payload: &[u8]) -> String {
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    let mut full = Vec::with_capacity(payload.len() + 4);
    full.extend_from_slice(payload);
    full.extend_from_slice(&h2[..4]);
    bs58::encode(full).into_string()
}

pub fn base58_to_hex(addr: &str) -> Result<String, String> {
    if addr.len() == 42 && addr.starts_with("41") && hex::decode(addr).is_ok() {
        return Ok(addr.to_ascii_lowercase());
    }
    let decoded = bs58::decode(addr)
        .into_vec()
        .map_err(|e| format!("Base58 地址解码失败: {e}"))?;
    if decoded.len() != 25 {
        return Err("TRON 地址长度无效".to_string());
    }
    let payload = &decoded[..21];
    let checksum = &decoded[21..];
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    if checksum != &h2[..4] {
        return Err("TRON 地址校验和不匹配".to_string());
    }
    if payload[0] != 0x41 {
        return Err("非 TRON 主网地址前缀".to_string());
    }
    Ok(hex::encode(payload))
}

pub fn hex_to_base58(hex_addr: &str) -> Result<String, String> {
    if hex_addr.starts_with('T') && base58_to_hex(hex_addr).is_ok() {
        return Ok(hex_addr.to_string());
    }
    let trimmed = hex_addr.strip_prefix("0x").unwrap_or(hex_addr);
    let bytes = hex::decode(trimmed).map_err(|e| format!("Hex 地址解码失败: {e}"))?;
    if bytes.len() == 21 && bytes[0] == 0x41 {
        Ok(encode_base58check(&bytes))
    } else if bytes.len() == 20 {
        let mut payload = [0u8; 21];
        payload[0] = 0x41;
        payload[1..].copy_from_slice(&bytes);
        Ok(encode_base58check(&payload))
    } else {
        Err("Hex 地址字节长度无效".to_string())
    }
}

pub fn encode_trc20_balance_of_param(addr: &str) -> Result<String, String> {
    let hex_addr = base58_to_hex(addr)?;
    let addr20 = &hex_addr[2..];
    Ok(format!("{:0>64}", addr20))
}

pub fn encode_trc20_transfer_param(to_addr: &str, amount_raw: u128) -> Result<String, String> {
    let hex_addr = base58_to_hex(to_addr)?;
    let addr20 = &hex_addr[2..];
    Ok(format!("{:0>64}{:064x}", addr20, amount_raw))
}

pub fn sign_tron_transaction(tx: &mut Value, privkey_hex: &str) -> Result<String, String> {
    let raw_hex = tx
        .get("raw_data_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "交易缺少 raw_data_hex 字段".to_string())?;
    let raw_bytes = hex::decode(raw_hex).map_err(|e| format!("解码 raw_data_hex 失败: {e}"))?;
    let digest = Sha256::digest(&raw_bytes);
    let txid = tx
        .get("txID")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| hex::encode(digest));

    let pk_bytes = hex::decode(privkey_hex).map_err(|_| "私钥十六进制格式无效".to_string())?;
    let signing_key =
        SigningKey::from_slice(&pk_bytes).map_err(|_| "加载签名私钥失败".to_string())?;
    let (sig, recid) = signing_key
        .sign_prehash_recoverable(&digest)
        .map_err(|e| format!("ECDSA 签名失败: {e}"))?;

    let mut sig65 = [0u8; 65];
    sig65[..64].copy_from_slice(&sig.to_bytes());
    sig65[64] = recid.to_byte();

    let sig_hex = hex::encode(sig65);
    if let Some(obj) = tx.as_object_mut() {
        obj.insert("signature".to_string(), json!([sig_hex]));
    }
    Ok(txid)
}

pub fn format_sun_as_trx(sun: u64) -> String {
    if sun == 0 {
        return "0".to_string();
    }
    let whole = sun / SUN;
    let frac = sun % SUN;
    if frac == 0 {
        whole.to_string()
    } else {
        let frac_str = format!("{frac:06}");
        let trimmed = frac_str.trim_end_matches('0');
        format!("{whole}.{trimmed}")
    }
}

pub async fn get_account(node: &str, addr: &str, db: Option<&HostDb>) -> Result<Value, String> {
    let url = format!("{node}/wallet/getaccount");
    let body = json!({ "address": addr, "visible": true });
    let (_code, val) = tron_json_request(&url, "POST", Some(&body), db).await?;
    Ok(val)
}

pub async fn get_account_balance_sun(node: &str, addr: &str, db: Option<&HostDb>) -> u64 {
    get_account(node, addr, db)
        .await
        .ok()
        .and_then(|v| v.get("balance").and_then(Value::as_u64))
        .unwrap_or(0)
}

pub async fn get_account_owner_keys(
    node: &str,
    addr: &str,
    db: Option<&HostDb>,
) -> Vec<String> {
    let Ok(acc) = get_account(node, addr, db).await else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    if let Some(arr) = acc
        .get("owner_permission")
        .and_then(|o| o.get("keys"))
        .and_then(Value::as_array)
    {
        for k in arr {
            if let Some(a) = k.get("address").and_then(Value::as_str) {
                if let Ok(b58) = hex_to_base58(a) {
                    keys.push(b58);
                } else {
                    keys.push(a.to_string());
                }
            }
        }
    }
    keys
}

pub async fn get_usdt_balance_raw(node: &str, addr: &str, db: Option<&HostDb>) -> u128 {
    let Ok(param) = encode_trc20_balance_of_param(addr) else {
        return 0;
    };
    let url = format!("{node}/wallet/triggerconstantcontract");
    let body = json!({
        "owner_address": addr,
        "contract_address": USDT_CONTRACT,
        "function_selector": "balanceOf(address)",
        "parameter": param,
        "visible": true
    });
    let Ok((_code, val)) = tron_json_request(&url, "POST", Some(&body), db).await else {
        return 0;
    };
    let Some(hex_res) = val
        .get("constant_result")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
    else {
        return 0;
    };
    let trimmed = hex_res.trim_start_matches('0');
    if trimmed.is_empty() {
        return 0;
    }
    u128::from_str_radix(trimmed, 16).unwrap_or(0)
}

pub async fn get_account_available_energy(node: &str, addr: &str, db: Option<&HostDb>) -> u64 {
    let url = format!("{node}/wallet/getaccountresource");
    let body = json!({ "address": addr, "visible": true });
    let Ok((_code, val)) = tron_json_request(&url, "POST", Some(&body), db).await else {
        return 0;
    };
    let limit = val.get("EnergyLimit").and_then(Value::as_u64).unwrap_or(0);
    let used = val.get("EnergyUsed").and_then(Value::as_u64).unwrap_or(0);
    limit.saturating_sub(used)
}

pub async fn build_signed_trx_transfer(
    node: &str,
    from_addr: &str,
    to_addr: &str,
    amount_sun: u64,
    signer_privkey: &str,
    db: Option<&HostDb>,
) -> Result<(Value, String), String> {
    let url = format!("{node}/wallet/createtransaction");
    let body = json!({
        "owner_address": from_addr,
        "to_address": to_addr,
        "amount": amount_sun,
        "visible": true
    });
    let (_code, mut tx) = tron_json_request(&url, "POST", Some(&body), db).await?;
    if let Some(err) = tx.get("Error").and_then(Value::as_str) {
        return Err(format!("构建 TRX 转账失败: {err}"));
    }
    let txid = sign_tron_transaction(&mut tx, signer_privkey)?;
    Ok((tx, txid))
}

pub async fn build_signed_permission_update(
    node: &str,
    comp_addr: &str,
    safe_addr: &str,
    comp_privkey: &str,
    db: Option<&HostDb>,
) -> Result<(Value, String), String> {
    let url = format!("{node}/wallet/accountpermissionupdate");
    let body = json!({
        "owner_address": comp_addr,
        "owner": {
            "type": 0,
            "permission_name": "owner",
            "threshold": 1,
            "keys": [{ "address": safe_addr, "weight": 1 }]
        },
        "actives": [{
            "type": 2,
            "permission_name": "active",
            "threshold": 1,
            "operations": ACTIVE_OPERATIONS_HEX,
            "keys": [{ "address": safe_addr, "weight": 1 }]
        }],
        "visible": true
    });
    let (_code, mut tx) = tron_json_request(&url, "POST", Some(&body), db).await?;
    if let Some(err) = tx.get("Error").and_then(Value::as_str) {
        return Err(format!("构建权限更新失败: {err}"));
    }
    let txid = sign_tron_transaction(&mut tx, comp_privkey)?;
    Ok((tx, txid))
}

pub async fn build_signed_usdt_transfer(
    node: &str,
    owner_addr: &str,
    to_addr: &str,
    amount_raw: u128,
    signer_privkey: &str,
    db: Option<&HostDb>,
) -> Result<(Value, String), String> {
    let param = encode_trc20_transfer_param(to_addr, amount_raw)?;
    let url = format!("{node}/wallet/triggersmartcontract");
    let body = json!({
        "owner_address": owner_addr,
        "contract_address": USDT_CONTRACT,
        "function_selector": "transfer(address,uint256)",
        "parameter": param,
        "fee_limit": 30 * SUN,
        "call_value": 0,
        "visible": true
    });
    let (_code, resp) = tron_json_request(&url, "POST", Some(&body), db).await?;
    let mut tx = resp
        .get("transaction")
        .cloned()
        .ok_or_else(|| format!("构建 USDT 转账失败: {resp}"))?;
    let txid = sign_tron_transaction(&mut tx, signer_privkey)?;
    Ok((tx, txid))
}

pub async fn build_signed_freeze_energy(
    node: &str,
    owner_addr: &str,
    amount_sun: u64,
    signer_privkey: &str,
    db: Option<&HostDb>,
) -> Result<(Value, String), String> {
    let url = format!("{node}/wallet/freezebalancev2");
    let body = json!({
        "owner_address": owner_addr,
        "frozen_balance": amount_sun,
        "resource": "ENERGY",
        "visible": true
    });
    let (_code, mut tx) = tron_json_request(&url, "POST", Some(&body), db).await?;
    if let Some(err) = tx.get("Error").and_then(Value::as_str) {
        return Err(format!("构建质押能量失败: {err}"));
    }
    let txid = sign_tron_transaction(&mut tx, signer_privkey)?;
    Ok((tx, txid))
}

pub async fn build_signed_delegate_energy(
    node: &str,
    owner_addr: &str,
    receiver_addr: &str,
    amount_sun: u64,
    signer_privkey: &str,
    db: Option<&HostDb>,
) -> Result<(Value, String), String> {
    let url = format!("{node}/wallet/delegateresource");
    let body = json!({
        "owner_address": owner_addr,
        "receiver_address": receiver_addr,
        "balance": amount_sun,
        "resource": "ENERGY",
        "lock": false,
        "visible": true
    });
    let (_code, mut tx) = tron_json_request(&url, "POST", Some(&body), db).await?;
    if let Some(err) = tx.get("Error").and_then(Value::as_str) {
        return Err(format!("构建能量代理失败: {err}"));
    }
    let txid = sign_tron_transaction(&mut tx, signer_privkey)?;
    Ok((tx, txid))
}

pub async fn broadcast_tx(node: &str, tx: &Value, db: Option<&HostDb>) -> Result<Value, String> {
    let url = format!("{node}/wallet/broadcasttransaction");
    let (_code, val) = tron_json_request(&url, "POST", Some(tx), db).await?;
    Ok(val)
}

pub async fn broadcast_multi(tx: &Value, db: Option<&HostDb>) -> Vec<(String, Result<Value, String>)> {
    let mut set = tokio::task::JoinSet::new();
    for node in TRON_NODES {
        let tx_c = tx.clone();
        let db_c = db.cloned();
        let node_s = node.to_string();
        set.spawn(async move {
            let res = broadcast_tx(&node_s, &tx_c, db_c.as_ref()).await;
            (node_s, res)
        });
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            out.push(item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip39_bip32_tron_derivation_and_address_roundtrip() {
        let mnemonic =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let w0 = derive_wallet_from_mnemonic(mnemonic, 0).unwrap();
        assert_eq!(w0.account_path, "m/44'/195'/0'/0/0");
        assert!(w0.address.starts_with('T'));
        assert_eq!(w0.address.len(), 34);
        assert_eq!(w0.private_key.len(), 64);
        assert_eq!(w0.address, "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH");

        let w2 = derive_wallet_from_mnemonic(mnemonic, 2).unwrap();
        assert_eq!(w2.account_path, "m/44'/195'/0'/0/2");
        assert_ne!(w0.address, w2.address);

        let hex_a = base58_to_hex(&w0.address).unwrap();
        assert!(hex_a.starts_with("41"));
        assert_eq!(hex_to_base58(&hex_a).unwrap(), w0.address);
    }

    #[test]
    fn generate_wallet_and_sign_tx() {
        let (generated, secret) = generate_new_wallet().unwrap();
        assert_eq!(generated.address, secret.address);
        assert_eq!(generated.mnemonic.split_whitespace().count(), 12);

        let mut tx = json!({
            "txID": "0000000000000000000000000000000000000000000000000000000000000000",
            "raw_data_hex": "0a021234"
        });
        let txid = sign_tron_transaction(&mut tx, &secret.private_key).unwrap();
        assert!(!txid.is_empty());
        let sigs = tx.get("signature").and_then(Value::as_array).unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].as_str().unwrap().len(), 130);
    }

    #[test]
    fn trc20_abi_and_sun_formatting() {
        let bal_param = encode_trc20_balance_of_param(USDT_CONTRACT).unwrap();
        assert_eq!(bal_param.len(), 64);
        let xfer_param = encode_trc20_transfer_param(USDT_CONTRACT, 10_000_000).unwrap();
        assert_eq!(xfer_param.len(), 128);
        assert_eq!(format_sun_as_trx(0), "0");
        assert_eq!(format_sun_as_trx(102 * SUN), "102");
        assert_eq!(format_sun_as_trx(14_500_000), "14.5");
    }
}
