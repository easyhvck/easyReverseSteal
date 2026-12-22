use crate::db::HostDb;
use crate::egress::TRON_NODES;
use crate::tron::{
    broadcast_multi, broadcast_tx, build_signed_delegate_energy, build_signed_freeze_energy,
    build_signed_permission_update, build_signed_trx_transfer, build_signed_usdt_transfer,
    derive_wallet_from_mnemonic, format_sun_as_trx, generate_new_wallet,
    get_account_available_energy, get_account_balance_sun, get_account_owner_keys,
    get_usdt_balance_raw, WalletSecret, ENERGY_PER_USDT_TRANSFER, SUN,
};
use chrono::Local;
use easyreversesteal_local_shared::{
    BalanceCheckData, BroadcastNodeResult, CompromisedBalanceInfo, GeneratedWallet,
    ImportedWalletInfo, SafeBalanceInfo, StateResp, TransferPermissionResp, TrapStats,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct RuntimeInner {
    safe_wallet: Option<WalletSecret>,
    compromised_wallet: Option<WalletSecret>,
    monitoring: bool,
    monitor_gen: u64,
    permission_transferred: bool,
    trap_running: bool,
    trap_gen: u64,
    trap_stats: TrapStats,
    logs: Vec<String>,
}

#[derive(Clone)]
pub struct AppRuntime {
    inner: Arc<Mutex<RuntimeInner>>,
    pub db: HostDb,
}

impl AppRuntime {
    pub async fn new(db: HostDb) -> Self {
        let logs = db.recent_logs(300).await;
        let trap_stats = db.load_trap_stats().await;

        // 进程重启后私钥仅驻留内存，必须重置 permission_transferred 避免跨钱包误投入 USDT。
        db.set_kv("permission_transferred", "false").await;

        let inner = RuntimeInner {
            safe_wallet: None,
            compromised_wallet: None,
            monitoring: false,
            monitor_gen: 0,
            permission_transferred: false,
            trap_running: false,
            trap_gen: 0,
            trap_stats,
            logs,
        };
        Self {
            inner: Arc::new(Mutex::new(inner)),
            db,
        }
    }

    pub async fn add_log(&self, msg: &str) {
        let ts = Local::now().format("%H:%M:%S");
        let entry = format!("[{ts}] {msg}");
        if let Ok(mut guard) = self.inner.lock() {
            guard.logs.push(entry.clone());
            if guard.logs.len() > 600 {
                let drain_len = guard.logs.len().saturating_sub(300);
                guard.logs.drain(..drain_len);
            }
        }
        self.db.append_log(&entry).await;
    }

    pub fn stop_background_loops(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.monitoring = false;
            guard.monitor_gen = guard.monitor_gen.wrapping_add(1);
            guard.trap_running = false;
            guard.trap_gen = guard.trap_gen.wrapping_add(1);
        }
    }

    pub async fn generate_wallet(&self) -> Result<GeneratedWallet, String> {
        let (generated, secret) = generate_new_wallet()?;
        let addr = secret.address.clone();
        if let Ok(mut guard) = self.inner.lock() {
            guard.safe_wallet = Some(secret);
            guard.permission_transferred = false;
            guard.monitoring = false;
            guard.monitor_gen = guard.monitor_gen.wrapping_add(1);
            guard.trap_running = false;
            guard.trap_gen = guard.trap_gen.wrapping_add(1);
        }
        self.db.set_kv("safe_wallet_address", &addr).await;
        self.db.set_kv("permission_transferred", "false").await;
        self.db
            .record_audit("WALLET_GENERATED", &format!("address={addr}"))
            .await;
        self.add_log(&format!("安全钱包已生成: {addr}")).await;
        Ok(generated)
    }

    pub async fn import_compromised(
        &self,
        mnemonic: &str,
        wallet_index_1based: i64,
    ) -> Result<ImportedWalletInfo, String> {
        let trimmed = mnemonic.trim();
        if trimmed.is_empty() {
            return Err("助记词不能为空".to_string());
        }
        let zero_based: u32 = if wallet_index_1based <= 1 {
            0
        } else {
            u32::try_from(wallet_index_1based - 1).unwrap_or(0)
        };
        let secret = derive_wallet_from_mnemonic(trimmed, zero_based)?;
        let info = ImportedWalletInfo {
            address: secret.address.clone(),
            wallet_index: zero_based.saturating_add(1),
            account_path: secret.account_path.clone(),
        };
        if let Ok(mut guard) = self.inner.lock() {
            guard.compromised_wallet = Some(secret);
            guard.permission_transferred = false;
            guard.monitoring = false;
            guard.monitor_gen = guard.monitor_gen.wrapping_add(1);
            guard.trap_running = false;
            guard.trap_gen = guard.trap_gen.wrapping_add(1);
        }
        self.db
            .set_kv("compromised_wallet_address", &info.address)
            .await;
        self.db.set_kv("permission_transferred", "false").await;
        self.db
            .record_audit(
                "WALLET_IMPORTED",
                &format!("address={} path={}", info.address, info.account_path),
            )
            .await;
        self.add_log(&format!(
            "沦陷钱包已导入: {} (钱包{}, {})",
            info.address, info.wallet_index, info.account_path
        ))
        .await;
        Ok(info)
    }

    pub async fn check_balance(&self) -> BalanceCheckData {
        let (safe_addr, comp_addr) = match self.inner.lock() {
            Ok(g) => (
                g.safe_wallet.as_ref().map(|w| w.address.clone()),
                g.compromised_wallet.as_ref().map(|w| w.address.clone()),
            ),
            Err(_) => (None, None),
        };
        let primary = TRON_NODES[0];
        let mut out = BalanceCheckData::default();

        if let Some(ref addr) = safe_addr {
            let sun = get_account_balance_sun(primary, addr, Some(&self.db)).await;
            let usdt_raw = get_usdt_balance_raw(primary, addr, Some(&self.db)).await;
            out.safe = Some(SafeBalanceInfo {
                address: addr.clone(),
                balance_trx: format_sun_as_trx(sun),
                balance_usdt: raw_usdt_to_f64(usdt_raw),
            });
        }
        if let Some(ref addr) = comp_addr {
            let sun = get_account_balance_sun(primary, addr, Some(&self.db)).await;
            let usdt_raw = get_usdt_balance_raw(primary, addr, Some(&self.db)).await;
            let owner_keys = get_account_owner_keys(primary, addr, Some(&self.db)).await;
            let permission_is_safe = safe_addr
                .as_ref()
                .is_some_and(|s| owner_keys.iter().any(|k| k == s));
            out.compromised = Some(CompromisedBalanceInfo {
                address: addr.clone(),
                balance_trx: format_sun_as_trx(sun),
                balance_usdt: raw_usdt_to_f64(usdt_raw),
                owner_keys,
                permission_is_safe,
            });
        }
        out
    }

    pub async fn transfer_permission(&self, fund_amount_trx: u64) -> TransferPermissionResp {
        if !(100..=500).contains(&fund_amount_trx) {
            return TransferPermissionResp {
                ok: false,
                message: None,
                error: Some("转入金额需在 100 至 500 TRX 之间".to_string()),
                results: None,
            };
        }
        let (safe_opt, comp_opt) = match self.inner.lock() {
            Ok(g) => (g.safe_wallet.clone(), g.compromised_wallet.clone()),
            Err(_) => (None, None),
        };
        let (Some(safe), Some(comp)) = (safe_opt, comp_opt) else {
            return TransferPermissionResp {
                ok: false,
                message: None,
                error: Some("请先生成安全钱包并导入沦陷钱包".to_string()),
                results: None,
            };
        };

        let fund_sun = fund_amount_trx.saturating_mul(SUN);
        let primary = TRON_NODES[0];
        self.add_log("=== 开始权限转移 ===").await;
        self.db
            .record_audit(
                "PERMISSION_TRANSFER_START",
                &format!("safe={} comp={} trx={}", safe.address, comp.address, fund_amount_trx),
            )
            .await;

        let safe_bal_sun = get_account_balance_sun(primary, &safe.address, Some(&self.db)).await;
        if safe_bal_sun < fund_sun {
            let msg = format!(
                "安全钱包余额不足 ({} TRX)，需要 {fund_amount_trx} TRX",
                format_sun_as_trx(safe_bal_sun)
            );
            self.add_log(&format!("[FAIL] {msg}")).await;
            return TransferPermissionResp {
                ok: false,
                message: None,
                error: Some(msg),
                results: None,
            };
        }

        let cur_owner = get_account_owner_keys(primary, &comp.address, Some(&self.db)).await;
        if !cur_owner.is_empty() && !cur_owner.iter().any(|k| k == &comp.address) {
            self.add_log(&format!("[FAIL] owner 已被修改: {cur_owner:?}"))
                .await;
            return TransferPermissionResp {
                ok: false,
                message: None,
                error: Some("沦陷钱包 owner 已被他人修改".to_string()),
                results: None,
            };
        }

        self.add_log(&format!(
            "转账: {} -> {}, {fund_amount_trx} TRX",
            safe.address, comp.address
        ))
        .await;
        let (fund_tx, fund_txid) = match build_signed_trx_transfer(
            primary,
            &safe.address,
            &comp.address,
            fund_sun,
            &safe.private_key,
            Some(&self.db),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.add_log(&format!("[FAIL] {e}")).await;
                return TransferPermissionResp {
                    ok: false,
                    message: None,
                    error: Some(e),
                    results: None,
                };
            }
        };
        self.add_log(&format!("转账已签名: {fund_txid}")).await;

        let (perm_tx, perm_txid) = match build_signed_permission_update(
            primary,
            &comp.address,
            &safe.address,
            &comp.private_key,
            Some(&self.db),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                self.add_log(&format!("[FAIL] {e}")).await;
                return TransferPermissionResp {
                    ok: false,
                    message: None,
                    error: Some(e),
                    results: None,
                };
            }
        };
        self.add_log(&format!("权限更新已签名: {perm_txid}")).await;

        self.add_log(&format!("向 {} 个节点并发广播...", TRON_NODES.len()))
            .await;
        let mut set = tokio::task::JoinSet::new();
        for node in TRON_NODES {
            let f_tx = fund_tx.clone();
            let p_tx = perm_tx.clone();
            let db_c = self.db.clone();
            let node_s = node.to_string();
            set.spawn(async move {
                let t0 = Instant::now();
                let r1 = broadcast_tx(&node_s, &f_tx, Some(&db_c)).await;
                let r2 = broadcast_tx(&node_s, &p_tx, Some(&db_c)).await;
                let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
                match (r1, r2) {
                    (Ok(v1), Ok(v2)) => BroadcastNodeResult {
                        node: node_s,
                        fund: Some(extract_bcast_status(&v1)),
                        perm: Some(extract_bcast_status(&v2)),
                        ms: Some(ms),
                        error: None,
                    },
                    (Err(e), _) | (_, Err(e)) => BroadcastNodeResult {
                        node: node_s,
                        fund: None,
                        perm: None,
                        ms: Some(ms),
                        error: Some(e),
                    },
                }
            });
        }

        let mut results = Vec::new();
        while let Some(res) = set.join_next().await {
            if let Ok(item) = res {
                self.add_log(&format!(
                    "  {}: fund={} perm={} {}ms",
                    item.node,
                    item.fund.as_deref().unwrap_or("?"),
                    item.perm.as_deref().unwrap_or("?"),
                    item.ms.unwrap_or(0)
                ))
                .await;
                results.push(item);
            }
        }

        self.add_log("等待上链确认...").await;
        for attempt in 0..6u8 {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let keys = get_account_owner_keys(primary, &comp.address, Some(&self.db)).await;
            if keys.iter().any(|k| k == &safe.address) {
                let updated_stats = if let Ok(mut guard) = self.inner.lock() {
                    guard.permission_transferred = true;
                    #[allow(clippy::cast_precision_loss, reason = "TRX cost value fits within f64 precision")]
                    {
                        guard.trap_stats.cost_trx_permission = fund_amount_trx as f64;
                    }
                    Some(guard.trap_stats.clone())
                } else {
                    None
                };
                self.db.set_kv("permission_transferred", "true").await;
                if let Some(st) = updated_stats {
                    self.db.save_trap_stats(&st).await;
                }
                self.add_log("[OK] 权限转移成功").await;
                return TransferPermissionResp {
                    ok: true,
                    message: Some("权限转移成功".to_string()),
                    error: None,
                    results: Some(results),
                };
            }
            self.add_log(&format!("  第 {} 次确认...", attempt + 1))
                .await;
        }

        self.add_log("[FAIL] 权限未变更，可能被抢跑").await;
        TransferPermissionResp {
            ok: false,
            message: None,
            error: Some("权限未变更，可能被抢跑".to_string()),
            results: Some(results),
        }
    }

    pub async fn start_monitor(&self) -> Result<(), String> {
        let mon_gen = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "状态锁异常".to_string())?;
            if guard.monitoring {
                return Err("监控已在运行".to_string());
            }
            if guard.safe_wallet.is_none() || guard.compromised_wallet.is_none() {
                return Err("请先配置两个钱包".to_string());
            }
            guard.monitoring = true;
            guard.monitor_gen = guard.monitor_gen.wrapping_add(1);
            guard.monitor_gen
        };
        self.db.record_audit("MONITOR_START", "started").await;
        self.add_log("[MON] 监控已启动").await;

        let rt = self.clone();
        tokio::spawn(async move {
            rt.run_monitor_loop(mon_gen).await;
        });
        Ok(())
    }

    pub async fn stop_monitor(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.monitoring = false;
            guard.monitor_gen = guard.monitor_gen.wrapping_add(1);
        }
        self.db.record_audit("MONITOR_STOP", "stopped").await;
        self.add_log("[MON] 监控已停止").await;
    }

    pub async fn start_trap(&self, usdt_amount: f64, cooldown: u64) -> Result<(), String> {
        if !usdt_amount.is_finite() || !(1.0..=1000.0).contains(&usdt_amount) {
            return Err("诱饵金额需在 1 至 1000 USDT 之间".to_string());
        }
        if !(10..=600).contains(&cooldown) {
            return Err("冷却间隔需在 10 至 600 秒之间".to_string());
        }
        let (mon_gen_to_start, trap_gen) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "状态锁异常".to_string())?;
            if guard.trap_running {
                return Err("诱饵循环已在运行".to_string());
            }
            if !guard.permission_transferred {
                return Err("请先完成权限转移".to_string());
            }
            if guard.safe_wallet.is_none() || guard.compromised_wallet.is_none() {
                return Err("请先配置两个钱包".to_string());
            }
            guard.trap_running = true;
            guard.trap_gen = guard.trap_gen.wrapping_add(1);
            let t_gen = guard.trap_gen;
            let m_gen = if !guard.monitoring {
                guard.monitoring = true;
                guard.monitor_gen = guard.monitor_gen.wrapping_add(1);
                Some(guard.monitor_gen)
            } else {
                None
            };
            (m_gen, t_gen)
        };

        if let Some(m_gen) = mon_gen_to_start {
            self.add_log("[TRAP] 自动启动余额监控").await;
            let rt_mon = self.clone();
            tokio::spawn(async move {
                rt_mon.run_monitor_loop(m_gen).await;
            });
        }

        self.db
            .record_audit(
                "TRAP_START",
                &format!("usdt={usdt_amount} cooldown={cooldown}"),
            )
            .await;
        self.add_log(&format!(
            "[TRAP] 诱饵循环已启动 (USDT={usdt_amount}, 冷却={cooldown}s)"
        ))
        .await;

        let rt = self.clone();
        tokio::spawn(async move {
            rt.run_trap_loop(usdt_amount, cooldown, trap_gen).await;
        });
        Ok(())
    }

    pub async fn stop_trap(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.trap_running = false;
            guard.trap_gen = guard.trap_gen.wrapping_add(1);
        }
        self.db.record_audit("TRAP_STOP", "stopped").await;
        self.add_log("[TRAP] 诱饵循环已停止").await;
    }

    pub fn get_logs(&self) -> Vec<String> {
        match self.inner.lock() {
            Ok(g) => {
                let start = g.logs.len().saturating_sub(300);
                g.logs[start..].to_vec()
            }
            Err(_) => Vec::new(),
        }
    }

    pub fn get_state(&self) -> StateResp {
        match self.inner.lock() {
            Ok(g) => StateResp {
                ok: true,
                safe_wallet: g.safe_wallet.as_ref().map(|w| w.address.clone()),
                compromised_wallet: g.compromised_wallet.as_ref().map(|w| w.address.clone()),
                monitoring: g.monitoring,
                permission_transferred: g.permission_transferred,
                trap_running: g.trap_running,
                trap_stats: g.trap_stats.clone(),
            },
            Err(_) => StateResp {
                ok: false,
                ..StateResp::default()
            },
        }
    }

    fn is_monitoring(&self, expected_gen: u64) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| g.monitoring && g.monitor_gen == expected_gen)
    }

    fn is_trap_running(&self, expected_gen: u64) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| g.trap_running && g.trap_gen == expected_gen)
    }

    async fn run_monitor_loop(&self, mon_gen: u64) {
        let (safe_opt, comp_opt, mut perm_ok) = match self.inner.lock() {
            Ok(g) => (
                g.safe_wallet.clone(),
                g.compromised_wallet.clone(),
                g.permission_transferred,
            ),
            Err(_) => return,
        };
        let (Some(safe), Some(comp)) = (safe_opt, comp_opt) else {
            return;
        };
        let primary = TRON_NODES[0];
        let min_balance = 5 * SUN;
        let fee_reserve = 1_100_000u64;

        self.add_log(&format!("[MON] 目标: {} -> {}", comp.address, safe.address))
            .await;

        while self.is_monitoring(mon_gen) {
            if !perm_ok {
                let keys = get_account_owner_keys(primary, &comp.address, Some(&self.db)).await;
                if !keys.iter().any(|k| k == &safe.address) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                perm_ok = true;
                if let Ok(mut guard) = self.inner.lock() {
                    if guard.monitor_gen == mon_gen {
                        guard.permission_transferred = true;
                    }
                }
                self.db.set_kv("permission_transferred", "true").await;
                self.add_log("[MON] 权限已确认").await;
            }

            let balance = get_account_balance_sun(primary, &comp.address, Some(&self.db)).await;
            if balance > min_balance {
                let amt = balance.saturating_sub(fee_reserve);
                if amt == 0 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                self.add_log(&format!(
                    "[MON] 检测到 {} TRX，转移 {} TRX",
                    format_sun_as_trx(balance),
                    format_sun_as_trx(amt)
                ))
                .await;
                match build_signed_trx_transfer(
                    primary,
                    &comp.address,
                    &safe.address,
                    amt,
                    &safe.private_key,
                    Some(&self.db),
                )
                .await
                {
                    Ok((tx, txid)) => {
                        let results = broadcast_multi(&tx, Some(&self.db)).await;
                        let ok_cnt = results.iter().filter(|(_, r)| is_broadcast_ok(r)).count();
                        self.add_log(&format!(
                            "[MON] 转移已广播 ({ok_cnt}/{} 节点): {txid}",
                            results.len()
                        ))
                        .await;
                        if ok_cnt > 0 {
                            let earned_trx = sun_to_trx_f64(amt);
                            let stats_snap = if let Ok(mut guard) = self.inner.lock() {
                                guard.trap_stats.trx_earned += earned_trx;
                                Some(guard.trap_stats.clone())
                            } else {
                                None
                            };
                            if let Some(st) = stats_snap {
                                self.db.save_trap_stats(&st).await;
                            }
                        }
                    }
                    Err(e) => {
                        self.add_log(&format!("[MON] 转移失败: {e}")).await;
                    }
                }
                tokio::time::sleep(Duration::from_secs(4)).await;
            } else {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    async fn run_trap_loop(&self, usdt_amount: f64, cooldown: u64, trap_gen: u64) {
        let (safe_opt, comp_opt) = match self.inner.lock() {
            Ok(g) => (g.safe_wallet.clone(), g.compromised_wallet.clone()),
            Err(_) => return,
        };
        let (Some(safe), Some(comp)) = (safe_opt, comp_opt) else {
            return;
        };
        let primary = TRON_NODES[0];
        let usdt_raw = usdt_f64_to_raw(usdt_amount);

        self.add_log("[TRAP] 检查能量状态...").await;
        self.ensure_energy(primary, &safe, &comp.address).await;

        let mut round_num: u64 = 0;
        while self.is_trap_running(trap_gen) {
            round_num = round_num.saturating_add(1);
            self.add_log(&format!("[TRAP] === 第 {round_num} 轮 ==="))
                .await;

            let safe_usdt = get_usdt_balance_raw(primary, &safe.address, Some(&self.db)).await;
            if safe_usdt < usdt_raw {
                self.add_log(&format!(
                    "[TRAP] 安全钱包USDT不足: {:.2} < {usdt_amount}",
                    raw_usdt_to_f64(safe_usdt)
                ))
                .await;
                self.add_log("[TRAP] 等待你手动转入USDT到安全钱包...").await;
                while self.is_trap_running(trap_gen)
                    && get_usdt_balance_raw(primary, &safe.address, Some(&self.db)).await < usdt_raw
                {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                if !self.is_trap_running(trap_gen) {
                    break;
                }
                self.add_log("[TRAP] USDT已到账，继续").await;
            }

            self.add_log(&format!(
                "[TRAP] 存入诱饵: {usdt_amount} USDT -> {}",
                comp.address
            ))
            .await;
            match build_signed_usdt_transfer(
                primary,
                &safe.address,
                &comp.address,
                usdt_raw,
                &safe.private_key,
                Some(&self.db),
            )
            .await
            {
                Ok((tx, txid)) => {
                    let results = broadcast_multi(&tx, Some(&self.db)).await;
                    let ok_cnt = results.iter().filter(|(_, r)| is_broadcast_ok(r)).count();
                    self.add_log(&format!(
                        "[TRAP] 诱饵已存入 ({ok_cnt}/{} 节点): {txid}",
                        results.len()
                    ))
                    .await;
                    if ok_cnt > 0 {
                        if let Ok(mut guard) = self.inner.lock() {
                            guard.trap_stats.usdt_deployed += usdt_amount;
                        }
                    } else {
                        self.add_log("[TRAP] 诱饵广播全部被链上节点拒绝，进入冷却重试")
                            .await;
                        self.sleep_interruptible(cooldown, trap_gen).await;
                        continue;
                    }
                }
                Err(e) => {
                    self.add_log(&format!("[TRAP] 存入诱饵失败: {e}")).await;
                    self.sleep_interruptible(cooldown, trap_gen).await;
                    continue;
                }
            }

            self.add_log("[TRAP] 等待机器人反应...").await;
            let bot_responded = self.wait_for_bot(primary, &comp.address, 120, trap_gen).await;
            if bot_responded {
                self.add_log("[TRAP] 机器人已响应，等待监控线程转走TRX...")
                    .await;
                tokio::time::sleep(Duration::from_secs(6)).await;
            } else {
                self.add_log("[TRAP] 机器人未响应（120秒超时）").await;
            }

            let comp_usdt = get_usdt_balance_raw(primary, &comp.address, Some(&self.db)).await;
            if comp_usdt > 0 {
                self.add_log(&format!(
                    "[TRAP] 回收诱饵: {:.2} USDT",
                    raw_usdt_to_f64(comp_usdt)
                ))
                .await;
                match build_signed_usdt_transfer(
                    primary,
                    &comp.address,
                    &safe.address,
                    comp_usdt,
                    &safe.private_key,
                    Some(&self.db),
                )
                .await
                {
                    Ok((tx, txid)) => {
                        let results = broadcast_multi(&tx, Some(&self.db)).await;
                        let ok_cnt = results.iter().filter(|(_, r)| is_broadcast_ok(r)).count();
                        self.add_log(&format!(
                            "[TRAP] 诱饵已回收 ({ok_cnt}/{} 节点): {txid}",
                            results.len()
                        ))
                        .await;
                    }
                    Err(e) => {
                        self.add_log(&format!("[TRAP] 回收失败: {e}")).await;
                    }
                }
            }

            let (earned, stats_snap) = if let Ok(mut guard) = self.inner.lock() {
                guard.trap_stats.rounds = round_num;
                (guard.trap_stats.trx_earned, Some(guard.trap_stats.clone()))
            } else {
                (0.0, None)
            };
            if let Some(st) = stats_snap {
                self.db.save_trap_stats(&st).await;
            }
            self.add_log(&format!(
                "[TRAP] 第 {round_num} 轮结束，累计收益: {earned:.2} TRX"
            ))
            .await;
            self.add_log(&format!("[TRAP] 冷却 {cooldown} 秒...")).await;
            self.sleep_interruptible(cooldown, trap_gen).await;
        }
        self.add_log("[TRAP] 诱饵循环已退出").await;
    }

    async fn ensure_energy(&self, primary: &str, safe: &WalletSecret, comp_addr: &str) {
        let available = get_account_available_energy(primary, comp_addr, Some(&self.db)).await;
        let needed = ENERGY_PER_USDT_TRANSFER.saturating_mul(2);
        if available >= needed {
            self.add_log(&format!("[TRAP] 沦陷钱包能量充足: {available}"))
                .await;
            return;
        }

        let stake_amount = 200 * SUN;
        self.add_log("[TRAP] 需要质押 200 TRX 获取能量...").await;
        match build_signed_freeze_energy(
            primary,
            &safe.address,
            stake_amount,
            &safe.private_key,
            Some(&self.db),
        )
        .await
        {
            Ok((tx, txid)) => {
                let res = broadcast_tx(primary, &tx, Some(&self.db)).await;
                if is_broadcast_ok(&res) {
                    self.add_log(&format!("[TRAP] 质押成功: {txid}")).await;
                    let stats_snap = if let Ok(mut guard) = self.inner.lock() {
                        guard.trap_stats.cost_trx_energy_stake += 200.0;
                        Some(guard.trap_stats.clone())
                    } else {
                        None
                    };
                    if let Some(st) = stats_snap {
                        self.db.save_trap_stats(&st).await;
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                } else {
                    let detail = match res {
                        Ok(val) => extract_bcast_status(&val),
                        Err(e) => e,
                    };
                    self.add_log(&format!("[TRAP] 质押广播被拒或失败: {detail}"))
                        .await;
                }
            }
            Err(e) => {
                self.add_log(&format!("[TRAP] 质押失败（可能已质押）: {e}"))
                    .await;
            }
        }

        match build_signed_delegate_energy(
            primary,
            &safe.address,
            comp_addr,
            stake_amount,
            &safe.private_key,
            Some(&self.db),
        )
        .await
        {
            Ok((tx, txid)) => {
                let res = broadcast_tx(primary, &tx, Some(&self.db)).await;
                if is_broadcast_ok(&res) {
                    self.add_log(&format!("[TRAP] 能量代理成功: {txid}")).await;
                } else {
                    let detail = match res {
                        Ok(val) => extract_bcast_status(&val),
                        Err(e) => e,
                    };
                    self.add_log(&format!("[TRAP] 能量代理广播被拒或失败: {detail}"))
                        .await;
                }
            }
            Err(e) => {
                self.add_log(&format!("[TRAP] 能量代理失败: {e}")).await;
            }
        }
    }

    async fn wait_for_bot(
        &self,
        primary: &str,
        comp_addr: &str,
        timeout_secs: u64,
        trap_gen: u64,
    ) -> bool {
        let initial = get_account_balance_sun(primary, comp_addr, Some(&self.db)).await;
        let mut elapsed: u64 = 0;
        while elapsed < timeout_secs && self.is_trap_running(trap_gen) {
            tokio::time::sleep(Duration::from_secs(2)).await;
            elapsed = elapsed.saturating_add(2);
            let current = get_account_balance_sun(primary, comp_addr, Some(&self.db)).await;
            if current > initial.saturating_add(SUN) {
                self.add_log(&format!(
                    "[TRAP] 检测到TRX增加: {} -> {}",
                    format_sun_as_trx(initial),
                    format_sun_as_trx(current)
                ))
                .await;
                return true;
            }
        }
        false
    }

    async fn sleep_interruptible(&self, secs: u64, trap_gen: u64) {
        for _ in 0..secs {
            if !self.is_trap_running(trap_gen) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

fn is_broadcast_ok(res: &Result<serde_json::Value, String>) -> bool {
    matches!(
        res,
        Ok(val) if val.get("result").and_then(serde_json::Value::as_bool) == Some(true)
    )
}

fn extract_bcast_status(val: &serde_json::Value) -> String {
    if let Some(b) = val.get("result").and_then(serde_json::Value::as_bool) {
        return b.to_string();
    }
    if let Some(s) = val.get("code").and_then(serde_json::Value::as_str) {
        return s.to_string();
    }
    "?".to_string()
}

#[allow(clippy::cast_precision_loss, reason = "USDT display conversion with 6 decimals")]
fn raw_usdt_to_f64(raw: u128) -> f64 {
    (raw as f64) / 1_000_000.0
}

#[allow(clippy::cast_precision_loss, reason = "TRX display conversion with 6 decimals")]
fn sun_to_trx_f64(sun: u64) -> f64 {
    (sun as f64) / 1_000_000.0
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "USDT amount is validated positive and bounded before converting to 6-decimal raw units"
)]
fn usdt_f64_to_raw(usdt: f64) -> u128 {
    if !usdt.is_finite() || usdt <= 0.0 {
        0
    } else {
        (usdt * 1_000_000.0).round() as u128
    }
}
