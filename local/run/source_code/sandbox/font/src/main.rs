use dioxus::prelude::*;
use easyreversesteal_local_shared::{
    ActionResp, BalanceCheckData, DataResp, GeneratedWallet, ImportCompromisedReq,
    ImportedWalletInfo, LogsResp, StartTrapReq, StateResp, TransferPermissionReq,
    TransferPermissionResp,
};
use gloo_net::http::Request;
use gloo_timers::future::TimeoutFuture;
use wasm_bindgen::JsCast;
use web_sys::{HtmlDialogElement, HtmlElement};

const STYLE_CSS: &str = include_str!("../assets/style.css");
const CONFIRM_DIALOG_ID: &str = "confirm-transfer-dialog";
const TRIGGER_TRANSFER_BTN_ID: &str = "btn-open-transfer-confirm";
const IME_END_GUARD_MS: f64 = 50.0;

fn main() {
    dioxus::launch(App);
}

fn open_modal_dialog(id: &str) {
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        if let Some(el) = doc.get_element_by_id(id) {
            if let Ok(dialog) = el.dyn_into::<HtmlDialogElement>() {
                if !dialog.open() && dialog.show_modal().is_err() {
                    dialog.set_open(true);
                }
            }
        }
    }
}

fn close_modal_dialog_and_restore_focus(dialog_id: &str, trigger_id: &str) {
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        if let Some(el) = doc.get_element_by_id(dialog_id) {
            if let Ok(dialog) = el.dyn_into::<HtmlDialogElement>() {
                if dialog.open() {
                    dialog.close();
                }
            }
        }
        if let Some(trigger) = doc.get_element_by_id(trigger_id) {
            if let Ok(html_el) = trigger.dyn_into::<HtmlElement>() {
                if html_el.focus().is_err() {
                    // Focus restore is best-effort if the trigger is detached or disabled.
                }
            }
        }
    }
}

async fn fetch_json_get<T: serde::de::DeserializeOwned>(url: &str) -> Result<T, String> {
    let resp = Request::get(url)
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {e}"))?;
    resp.json::<T>()
        .await
        .map_err(|e| format!("响应解析失败: {e}"))
}

async fn fetch_json_post<B: serde::Serialize, T: serde::de::DeserializeOwned>(
    url: &str,
    body: Option<&B>,
) -> Result<T, String> {
    let builder = Request::post(url).header("Content-Type", "application/json");
    let req = if let Some(b) = body {
        builder
            .json(b)
            .map_err(|e| format!("请求序列化失败: {e}"))?
    } else {
        builder
            .body("{}")
            .map_err(|e| format!("构建请求失败: {e}"))?
    };
    let resp = req
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {e}"))?;
    resp.json::<T>()
        .await
        .map_err(|e| format!("响应解析失败: {e}"))
}

fn run_import_compromised(
    mnemonic_input: Signal<String>,
    wallet_index: Signal<i64>,
    mut mnemonic_error: Signal<Option<String>>,
    mut err_banner: Signal<Option<String>>,
    mut imported_info: Signal<Option<ImportedWalletInfo>>,
    mut state_data: Signal<StateResp>,
    mut balance_data: Signal<BalanceCheckData>,
) {
    let mn = mnemonic_input.read().trim().to_string();
    if mn.is_empty() {
        mnemonic_error.set(Some("请输入 12 个助记词，以空格分隔".to_string()));
        return;
    }
    mnemonic_error.set(None);
    let idx = *wallet_index.read();
    err_banner.set(None);
    spawn(async move {
        let body = ImportCompromisedReq {
            mnemonic: mn,
            wallet_index: idx,
        };
        match fetch_json_post::<ImportCompromisedReq, DataResp<ImportedWalletInfo>>(
            "/api/import_compromised",
            Some(&body),
        )
        .await
        {
            Ok(resp) if resp.ok => {
                if let Some(info) = resp.data {
                    imported_info.set(Some(info));
                }
                if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                    if st.ok {
                        state_data.set(st);
                    }
                }
                if let Ok(br) =
                    fetch_json_get::<DataResp<BalanceCheckData>>("/api/check_balance").await
                {
                    if br.ok {
                        if let Some(d) = br.data {
                            balance_data.set(d);
                        }
                    }
                }
            }
            Ok(resp) => {
                let msg = resp.error.unwrap_or_else(|| "导入失败".to_string());
                mnemonic_error.set(Some(msg.clone()));
                err_banner.set(Some(msg));
            }
            Err(e) => err_banner.set(Some(e)),
        }
    });
}

#[component]
fn App() -> Element {
    let mut active_step = use_signal(|| 1u8);
    let mut err_banner = use_signal(|| Option::<String>::None);

    let mut safe_generated = use_signal(|| Option::<GeneratedWallet>::None);
    let imported_info = use_signal(|| Option::<ImportedWalletInfo>::None);
    let mut balance_data = use_signal(BalanceCheckData::default);
    let mut state_data = use_signal(StateResp::default);
    let mut logs = use_signal(Vec::<String>::new);

    let mut mnemonic_input = use_signal(String::new);
    let mut mnemonic_error = use_signal(|| Option::<String>::None);
    let mut is_composing = use_signal(|| false);
    let mut composition_ended_at = use_signal(|| 0.0f64);
    let mut wallet_index = use_signal(|| 3i64);

    let mut fund_amount = use_signal(|| "102".to_string());
    let mut fund_error = use_signal(|| Option::<String>::None);
    let mut transferring = use_signal(|| false);
    let mut transfer_result = use_signal(|| Option::<(bool, String)>::None);

    let mut trap_usdt = use_signal(|| "10".to_string());
    let mut trap_cooldown = use_signal(|| "60".to_string());
    let mut trap_usdt_error = use_signal(|| Option::<String>::None);
    let mut trap_cooldown_error = use_signal(|| Option::<String>::None);

    use_future(move || async move {
        let mut tick: u64 = 0;
        loop {
            if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                if st.ok {
                    state_data.set(st);
                }
            }
            if let Ok(lr) = fetch_json_get::<LogsResp>("/api/logs").await {
                if lr.ok {
                    logs.set(lr.logs);
                }
            }
            if tick.is_multiple_of(3) {
                if let Ok(br) =
                    fetch_json_get::<DataResp<BalanceCheckData>>("/api/check_balance").await
                {
                    if br.ok {
                        if let Some(d) = br.data {
                            balance_data.set(d);
                        }
                    }
                }
            }
            tick = tick.saturating_add(1);
            TimeoutFuture::new(2_000).await;
        }
    });

    let refresh_balance = move || {
        spawn(async move {
            match fetch_json_get::<DataResp<BalanceCheckData>>("/api/check_balance").await {
                Ok(resp) if resp.ok => {
                    if let Some(d) = resp.data {
                        balance_data.set(d);
                    }
                }
                Ok(resp) => {
                    if let Some(e) = resp.error {
                        err_banner.set(Some(e));
                    }
                }
                Err(e) => err_banner.set(Some(e)),
            }
        });
    };

    let st = state_data.read().clone();
    let bal = balance_data.read().clone();
    let stats = st.trap_stats.clone();

    let s1_done = safe_generated.read().is_some() || st.safe_wallet.is_some();
    let s2_done = bal
        .safe
        .as_ref()
        .is_some_and(|s| s.balance_trx.parse::<f64>().unwrap_or(0.0) > 0.0);
    let s3_done = imported_info.read().is_some() || st.compromised_wallet.is_some();
    let s4_done = st.permission_transferred;
    let s5_done = st.trap_running;
    let s6_done = st.monitoring || st.trap_running;

    let net = stats.trx_earned - stats.cost_trx_permission - stats.cost_trx_fees;
    let net_sign = if net >= 0.0 { "+" } else { "" };
    let net_class = if net >= 0.0 {
        "val fin-net-pos"
    } else {
        "val fin-net-neg"
    };

    let safe_addr_display = safe_generated
        .read()
        .as_ref()
        .map(|w| w.address.clone())
        .or_else(|| st.safe_wallet.clone())
        .unwrap_or_else(|| "请先生成钱包".to_string());

    let nav_cls = |step: u8, done: bool| -> String {
        let mut s = "nav-item".to_string();
        if *active_step.read() == step {
            s.push_str(" active");
        }
        if done {
            s.push_str(" done");
        }
        s
    };

    let mn_invalid = mnemonic_error.read().is_some();
    let fund_invalid = fund_error.read().is_some();
    let trap_usdt_invalid = trap_usdt_error.read().is_some();
    let trap_cooldown_invalid = trap_cooldown_error.read().is_some();

    rsx! {
        style { "{STYLE_CSS}" }
        div { class: "wrap",
            nav { class: "nav", aria_label: "操作步骤导航",
                div { class: "nav-head",
                    h1 {
                        "easy"
                        span { "AntiSteal" }
                    }
                    p { "反向套取扫链机器人资产" }
                }
                div { class: "nav-items",
                    a { class: "{nav_cls(1, s1_done)}", href: "#s1", onclick: move |_| active_step.set(1),
                        span { class: "num", "1" }
                        "生成安全钱包"
                    }
                    a { class: "{nav_cls(2, s2_done)}", href: "#s2", onclick: move |_| active_step.set(2),
                        span { class: "num", "2" }
                        "充值 TRX"
                    }
                    a { class: "{nav_cls(3, s3_done)}", href: "#s3", onclick: move |_| active_step.set(3),
                        span { class: "num", "3" }
                        "导入沦陷钱包"
                    }
                    a { class: "{nav_cls(4, s4_done)}", href: "#s4", onclick: move |_| active_step.set(4),
                        span { class: "num", "4" }
                        "转移权限"
                    }
                    a { class: "{nav_cls(5, s5_done)}", href: "#s5", onclick: move |_| active_step.set(5),
                        span { class: "num", "5" }
                        "诱饵循环"
                    }
                    a { class: "{nav_cls(6, s6_done)}", href: "#s6", onclick: move |_| active_step.set(6),
                        span { class: "num", "6" }
                        "余额监控"
                    }
                    a { class: "{nav_cls(7, false)}", href: "#s7", onclick: move |_| active_step.set(7),
                        span { class: "num", "L" }
                        "运行日志"
                    }
                }
                div { class: "finance",
                    h3 { "成本 / 收益" }
                    div { class: "fin-row cost",
                        span { class: "lbl", "权限变更" }
                        span { class: "val", "{stats.cost_trx_permission:.0} TRX" }
                    }
                    div { class: "fin-row cost",
                        span { class: "lbl", "能量质押" }
                        span { class: "val", "{stats.cost_trx_energy_stake:.0} TRX" }
                    }
                    div { class: "fin-row cost",
                        span { class: "lbl", "手续费" }
                        span { class: "val", "{stats.cost_trx_fees:.1} TRX" }
                    }
                    div { class: "fin-divider" }
                    div { class: "fin-row income",
                        span { class: "lbl", "收割 TRX" }
                        span { class: "val", "{stats.trx_earned:.2} TRX" }
                    }
                    div { class: "fin-divider" }
                    div { class: "fin-row net",
                        span { class: "lbl", "净收益" }
                        span { class: "{net_class}", "{net_sign}{net:.2} TRX" }
                    }
                    div { class: "fin-note", "* 能量质押为锁定非消耗，可解冻回收" }
                }
            }

            main { class: "main",
                if let Some(msg) = err_banner.read().clone() {
                    div { class: "alert-banner", role: "alert", aria_live: "polite",
                        span { "{msg}" }
                        button {
                            class: "btn btn-secondary",
                            r#type: "button",
                            onclick: move |_| err_banner.set(None),
                            "关闭"
                        }
                    }
                }

                // S1: 生成安全钱包
                section { class: "section", id: "s1",
                    div { class: "card",
                        h2 {
                            span { class: "step-num", "1" }
                            "生成安全钱包"
                        }
                        p { class: "desc", "创建一个全新的 TRON 钱包，用于接管沦陷钱包的控制权并接收收割的 TRX。" }
                        div { class: "btn-row",
                            button {
                                class: "btn btn-primary",
                                r#type: "button",
                                onclick: move |_| {
                                    err_banner.set(None);
                                    spawn(async move {
                                        match fetch_json_post::<(), DataResp<GeneratedWallet>>(
                                            "/api/generate_wallet",
                                            None,
                                        )
                                        .await
                                        {
                                            Ok(resp) if resp.ok => {
                                                if let Some(w) = resp.data {
                                                    safe_generated.set(Some(w));
                                                }
                                                if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                                                    if st.ok {
                                                        state_data.set(st);
                                                    }
                                                }
                                            }
                                            Ok(resp) => err_banner.set(Some(
                                                resp.error.unwrap_or_else(|| "生成钱包失败".to_string()),
                                            )),
                                            Err(e) => err_banner.set(Some(e)),
                                        }
                                    });
                                },
                                "生成钱包"
                            }
                        }
                        div { class: "info-box",
                            if let Some(w) = safe_generated.read().clone() {
                                div { class: "info-line",
                                    strong { "Address: " }
                                    "{w.address}"
                                }
                                div { class: "info-line",
                                    strong { "Mnemonic: " }
                                    "{w.mnemonic}"
                                }
                                div { class: "info-line",
                                    strong { "Key: " }
                                    "{w.private_key}"
                                }
                            } else if let Some(addr) = st.safe_wallet.clone() {
                                div { class: "info-line",
                                    strong { "Address: " }
                                    "{addr}"
                                }
                            } else {
                                "点击按钮生成"
                            }
                        }
                        div { class: "tip", "请务必备份助记词和私钥，丢失将无法恢复资产。" }
                    }
                }

                // S2: 充值 TRX
                section { class: "section", id: "s2",
                    div { class: "card",
                        h2 {
                            span { class: "step-num", "2" }
                            "充值 TRX"
                        }
                        p { class: "desc", "向安全钱包地址转入 TRX。" }
                        div { class: "info-box", "{safe_addr_display}" }
                        div { class: "btn-row",
                            button {
                                class: "btn btn-secondary",
                                r#type: "button",
                                onclick: move |_| refresh_balance(),
                                "刷新余额"
                            }
                        }
                        div { class: "bal",
                            span { class: "bal-trx",
                                "{bal.safe.as_ref().map_or(\"0\", |s| s.balance_trx.as_str())} TRX"
                            }
                            span { class: "bal-usdt",
                                "{bal.safe.as_ref().map_or(0.0, |s| s.balance_usdt):.2} USDT"
                            }
                        }
                        div { class: "cost-note",
                            div { strong { "成本明细：" } }
                            div { "- 权限变更手续费：100 TRX（不可回收）" }
                            div { "- 转账余量：2 TRX" }
                            div { "- 能量质押（可选）：约 200 TRX（可解冻回收）" }
                            div { strong { "建议充入：最少 102 TRX，推荐 300 TRX" } }
                        }
                    }
                }

                // S3: 导入沦陷钱包
                section { class: "section", id: "s3",
                    div { class: "card",
                        h2 {
                            span { class: "step-num", "3" }
                            "导入沦陷钱包"
                        }
                        p { class: "desc", "填入被盗钱包的助记词。OKX/MetaMask 同一助记词下不同序号对应不同地址。" }
                        form {
                            novalidate: true,
                            onsubmit: move |ev| {
                                ev.prevent_default();
                                run_import_compromised(
                                    mnemonic_input,
                                    wallet_index,
                                    mnemonic_error,
                                    err_banner,
                                    imported_info,
                                    state_data,
                                    balance_data,
                                );
                            },
                            label { r#for: "mnemonic-textarea", "助记词（12 个英文单词，空格分隔）" }
                            textarea {
                                id: "mnemonic-textarea",
                                placeholder: "输入 12 个助记词，空格分隔",
                                rows: 2,
                                required: true,
                                autocomplete: "off",
                                spellcheck: false,
                                aria_invalid: if mn_invalid { "true" } else { "false" },
                                aria_describedby: if mn_invalid { Some("mnemonic-error") } else { None },
                                value: "{mnemonic_input}",
                                oninput: move |ev| {
                                    mnemonic_input.set(ev.value());
                                    if mnemonic_error.read().is_some() {
                                        mnemonic_error.set(None);
                                    }
                                },
                                oncompositionstart: move |_| is_composing.set(true),
                                oncompositionend: move |_| {
                                    is_composing.set(false);
                                    composition_ended_at.set(js_sys::Date::now());
                                },
                                onkeydown: move |ev| {
                                    let recently_composed =
                                        (js_sys::Date::now() - *composition_ended_at.read())
                                            < IME_END_GUARD_MS;
                                    if ev.key() == Key::Enter
                                        && !ev.modifiers().shift()
                                        && !*is_composing.read()
                                        && !recently_composed
                                    {
                                        ev.prevent_default();
                                        run_import_compromised(
                                            mnemonic_input,
                                            wallet_index,
                                            mnemonic_error,
                                            err_banner,
                                            imported_info,
                                            state_data,
                                            balance_data,
                                        );
                                    }
                                },
                            }
                            if let Some(merr) = mnemonic_error.read().clone() {
                                p { id: "mnemonic-error", class: "field-error", role: "alert", "{merr}" }
                            }
                            label {
                                "钱包序号"
                                select {
                                    class: "wallet-select",
                                    value: "{wallet_index}",
                                    onchange: move |ev| {
                                        if let Ok(v) = ev.value().parse::<i64>() {
                                            wallet_index.set(v);
                                        }
                                    },
                                    option { value: "1", "钱包 1" }
                                    option { value: "2", "钱包 2" }
                                    option { value: "3", "钱包 3" }
                                    option { value: "4", "钱包 4" }
                                    option { value: "5", "钱包 5" }
                                    option { value: "6", "钱包 6" }
                                    option { value: "7", "钱包 7" }
                                    option { value: "8", "钱包 8" }
                                }
                            }
                            div { class: "btn-row",
                                button {
                                    class: "btn btn-primary",
                                    r#type: "submit",
                                    "导入"
                                }
                                button {
                                    class: "btn btn-secondary",
                                    r#type: "button",
                                    onclick: move |_| refresh_balance(),
                                    "刷新"
                                }
                            }
                        }
                        div { class: "info-box",
                            if let Some(info) = imported_info.read().clone() {
                                div { class: "info-line",
                                    strong { "Address: " }
                                    "{info.address}"
                                }
                                div { class: "info-line",
                                    strong { "Wallet #{info.wallet_index} " }
                                    "{info.account_path}"
                                }
                            } else if let Some(addr) = st.compromised_wallet.clone() {
                                div { class: "info-line",
                                    strong { "Address: " }
                                    "{addr}"
                                }
                            } else {
                                "尚未导入"
                            }
                        }
                        if let Some(cb) = bal.compromised {
                            div { class: "bal",
                                span { class: "bal-trx", "{cb.balance_trx} TRX" }
                                span { class: "bal-usdt", "{cb.balance_usdt:.2} USDT" }
                            }
                            div { class: "perm-info",
                                if cb.permission_is_safe {
                                    span { class: "badge badge-ok", "OWNER = 安全钱包" }
                                } else if !cb.owner_keys.is_empty() {
                                    span { class: "badge badge-warn", "Owner: {cb.owner_keys.join(\", \")}" }
                                } else {
                                    "Owner: 默认"
                                }
                            }
                        }
                    }
                }

                // S4: 转移权限
                section { class: "section", id: "s4",
                    div { class: "card",
                        h2 {
                            span { class: "step-num", "4" }
                            "转移权限"
                        }
                        p { class: "desc", "安全钱包向沦陷钱包转入 TRX，同时发起 AccountPermissionUpdate 将 owner/active 切换到安全钱包。两笔交易通过 3 个节点并发广播。" }
                        form {
                            novalidate: true,
                            onsubmit: move |ev| {
                                ev.prevent_default();
                                match fund_amount.read().trim().parse::<u64>() {
                                    Ok(v) if (100..=500).contains(&v) => {
                                        fund_error.set(None);
                                        open_modal_dialog(CONFIRM_DIALOG_ID);
                                    }
                                    _ => {
                                        fund_error.set(Some("转入金额需在 100 至 500 TRX 之间".to_string()));
                                    }
                                }
                            },
                            label {
                                "转入金额 (TRX) "
                                input {
                                    r#type: "number",
                                    min: "100",
                                    max: "500",
                                    required: true,
                                    aria_invalid: if fund_invalid { "true" } else { "false" },
                                    aria_describedby: if fund_invalid { Some("fund-error") } else { None },
                                    value: "{fund_amount}",
                                    oninput: move |ev| {
                                        fund_amount.set(ev.value());
                                        if fund_error.read().is_some() {
                                            fund_error.set(None);
                                        }
                                    },
                                }
                            }
                            if let Some(ferr) = fund_error.read().clone() {
                                p { id: "fund-error", class: "field-error", role: "alert", "{ferr}" }
                            }
                            div { class: "btn-row",
                                button {
                                    id: "{TRIGGER_TRANSFER_BTN_ID}",
                                    class: "btn btn-danger",
                                    r#type: "submit",
                                    disabled: *transferring.read(),
                                    if *transferring.read() {
                                        "执行中..."
                                    } else {
                                        "执行权限转移"
                                    }
                                }
                            }
                        }

                        dialog {
                            id: "{CONFIRM_DIALOG_ID}",
                            class: "confirm-modal",
                            aria_labelledby: "confirm-transfer-title",
                            aria_describedby: "confirm-transfer-desc",
                            oncancel: move |_| {
                                close_modal_dialog_and_restore_focus(
                                    CONFIRM_DIALOG_ID,
                                    TRIGGER_TRANSFER_BTN_ID,
                                );
                            },
                            h3 { id: "confirm-transfer-title", class: "confirm-title", "确认执行权限转移？" }
                            p { id: "confirm-transfer-desc", class: "confirm-desc",
                                "将向沦陷钱包转出 {fund_amount} TRX 并尝试抢跑变更 owner/active 权限；其中约 100 TRX 为链上固定费用，失败可能损失转出的 TRX。"
                            }
                            div { class: "confirm-actions",
                                button {
                                    class: "btn btn-secondary",
                                    r#type: "button",
                                    autofocus: true,
                                    onclick: move |_| {
                                        close_modal_dialog_and_restore_focus(
                                            CONFIRM_DIALOG_ID,
                                            TRIGGER_TRANSFER_BTN_ID,
                                        );
                                    },
                                    "取消"
                                }
                                button {
                                    class: "btn btn-danger",
                                    r#type: "button",
                                    onclick: move |_| {
                                        close_modal_dialog_and_restore_focus(
                                            CONFIRM_DIALOG_ID,
                                            TRIGGER_TRANSFER_BTN_ID,
                                        );
                                        transferring.set(true);
                                        let amt = fund_amount.read().parse::<u64>().unwrap_or(102);
                                        spawn(async move {
                                            let body = TransferPermissionReq { fund_amount: amt };
                                            match fetch_json_post::<TransferPermissionReq, TransferPermissionResp>(
                                                "/api/transfer_permission",
                                                Some(&body),
                                            )
                                            .await
                                            {
                                                Ok(resp) => {
                                                    let msg = if resp.ok {
                                                        resp.message.unwrap_or_else(|| "权限转移成功".to_string())
                                                    } else {
                                                        resp.error.unwrap_or_else(|| "权限转移失败".to_string())
                                                    };
                                                    transfer_result.set(Some((resp.ok, msg)));
                                                }
                                                Err(e) => transfer_result.set(Some((false, e))),
                                            }
                                            transferring.set(false);
                                            if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                                                if st.ok {
                                                    state_data.set(st);
                                                }
                                            }
                                            if let Ok(br) = fetch_json_get::<DataResp<BalanceCheckData>>(
                                                "/api/check_balance",
                                            )
                                            .await
                                            {
                                                if br.ok {
                                                    if let Some(d) = br.data {
                                                        balance_data.set(d);
                                                    }
                                                }
                                            }
                                        });
                                    },
                                    "确认执行"
                                }
                            }
                        }

                        div { class: "info-box",
                            if let Some((ok, msg)) = transfer_result.read().clone() {
                                if ok {
                                    span { class: "ok-text", "[OK] {msg}" }
                                } else {
                                    span { class: "err-text", "[FAIL] {msg}" }
                                }
                            }
                        }
                        div { class: "cost-note",
                            div {
                                strong { "成本：" }
                                "转入的 TRX 中约 100 被链上扣除（权限变更固定费用），不可回收。"
                            }
                            div {
                                strong { "风险：" }
                                "如果被攻击者机器人抢跑，转入的全部 TRX 可能损失。"
                            }
                        }
                    }
                }

                // S5: 诱饵循环
                section { class: "section", id: "s5",
                    div { class: "card",
                        h2 {
                            span { class: "step-num", "5" }
                            "诱饵循环"
                        }
                        p { class: "desc",
                            strong { "原理：" }
                            "向沦陷钱包存入 USDT 诱饵 -> 机器人检测到后垫入 TRX -> 机器人转 USDT 失败（权限已变更）-> 监控线程秒转走 TRX -> 回收 USDT -> 冷却后重复。"
                        }
                        p { class: "desc",
                            strong { "每轮收益：" }
                            "机器人垫入约 14 TRX。你的 USDT 始终安全。"
                            strong { " 建议诱饵 >= 10 USDT" }
                            "（链上分析该机器人最低触发金额约 10 USDT）。"
                        }
                        form {
                            novalidate: true,
                            onsubmit: move |ev| {
                                ev.prevent_default();
                                err_banner.set(None);
                                let usdt = match trap_usdt.read().trim().parse::<f64>() {
                                    Ok(v) if v.is_finite() && (1.0..=1000.0).contains(&v) => {
                                        trap_usdt_error.set(None);
                                        Some(v)
                                    }
                                    _ => {
                                        trap_usdt_error.set(Some("诱饵金额需在 1 至 1000 USDT 之间".to_string()));
                                        None
                                    }
                                };
                                let cd = match trap_cooldown.read().trim().parse::<u64>() {
                                    Ok(v) if (10..=600).contains(&v) => {
                                        trap_cooldown_error.set(None);
                                        Some(v)
                                    }
                                    _ => {
                                        trap_cooldown_error.set(Some("冷却间隔需在 10 至 600 秒之间".to_string()));
                                        None
                                    }
                                };
                                let (Some(usdt), Some(cd)) = (usdt, cd) else {
                                    return;
                                };
                                spawn(async move {
                                    let body = StartTrapReq {
                                        usdt_amount: usdt,
                                        cooldown: cd,
                                    };
                                    match fetch_json_post::<StartTrapReq, ActionResp>(
                                        "/api/start_trap",
                                        Some(&body),
                                    )
                                    .await
                                    {
                                        Ok(resp) if resp.ok => {
                                            if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                                                if st.ok {
                                                    state_data.set(st);
                                                }
                                            }
                                        }
                                        Ok(resp) => err_banner.set(Some(
                                            resp.error.unwrap_or_else(|| "启动诱饵循环失败".to_string()),
                                        )),
                                        Err(e) => err_banner.set(Some(e)),
                                    }
                                });
                            },
                            div { class: "row-inputs",
                                label {
                                    "诱饵金额 (USDT) "
                                    input {
                                        r#type: "number",
                                        min: "1",
                                        max: "1000",
                                        required: true,
                                        aria_invalid: if trap_usdt_invalid { "true" } else { "false" },
                                        aria_describedby: if trap_usdt_invalid { Some("trap-usdt-error") } else { None },
                                        value: "{trap_usdt}",
                                        oninput: move |ev| {
                                            trap_usdt.set(ev.value());
                                            if trap_usdt_error.read().is_some() {
                                                trap_usdt_error.set(None);
                                            }
                                        },
                                    }
                                }
                                label {
                                    "冷却间隔 (秒) "
                                    input {
                                        r#type: "number",
                                        min: "10",
                                        max: "600",
                                        required: true,
                                        aria_invalid: if trap_cooldown_invalid { "true" } else { "false" },
                                        aria_describedby: if trap_cooldown_invalid { Some("trap-cooldown-error") } else { None },
                                        value: "{trap_cooldown}",
                                        oninput: move |ev| {
                                            trap_cooldown.set(ev.value());
                                            if trap_cooldown_error.read().is_some() {
                                                trap_cooldown_error.set(None);
                                            }
                                        },
                                    }
                                }
                            }
                            if let Some(uerr) = trap_usdt_error.read().clone() {
                                p { id: "trap-usdt-error", class: "field-error", role: "alert", "{uerr}" }
                            }
                            if let Some(cerr) = trap_cooldown_error.read().clone() {
                                p { id: "trap-cooldown-error", class: "field-error", role: "alert", "{cerr}" }
                            }
                            div { class: "btn-row",
                                button {
                                    class: "btn btn-success",
                                    r#type: "submit",
                                    "启动诱饵循环"
                                }
                                button {
                                    class: "btn btn-secondary",
                                    r#type: "button",
                                    onclick: move |_| {
                                        err_banner.set(None);
                                        spawn(async move {
                                            match fetch_json_post::<(), ActionResp>("/api/stop_trap", None).await {
                                                Ok(resp) if !resp.ok => {
                                                    err_banner.set(Some(
                                                        resp.error.unwrap_or_else(|| "停止诱饵循环失败".to_string()),
                                                    ));
                                                }
                                                Err(e) => err_banner.set(Some(e)),
                                                Ok(_) => {}
                                            }
                                            if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                                                if st.ok {
                                                    state_data.set(st);
                                                }
                                            }
                                        });
                                    },
                                    "停止"
                                }
                            }
                        }
                        div { class: "info-box",
                            if st.trap_running {
                                span { class: "dot dot-on" }
                                "运行中"
                            } else {
                                span { class: "dot dot-off" }
                                "未启动"
                            }
                        }
                        div { class: "stats",
                            div { class: "stat",
                                div { class: "num", "{stats.rounds}" }
                                div { class: "lbl", "轮次" }
                            }
                            div { class: "stat",
                                div { class: "num", "{stats.trx_earned:.2}" }
                                div { class: "lbl", "收割 TRX" }
                            }
                            div { class: "stat",
                                div { class: "num", "{stats.usdt_deployed:.1}" }
                                div { class: "lbl", "部署 USDT" }
                            }
                        }
                        div { class: "tip", "系统会自动质押 TRX 获取能量并代理给沦陷钱包，使 USDT 转账零手续费。启动后也会自动开启余额监控。" }
                    }
                }

                // S6: 余额监控
                section { class: "section", id: "s6",
                    div { class: "card",
                        h2 {
                            span { class: "step-num", "6" }
                            "余额监控"
                        }
                        p { class: "desc", "实时监控沦陷钱包 TRX 余额，超过 5 TRX 时自动构建交易并多节点广播转移至安全钱包。诱饵循环启动时会自动开启。" }
                        div { class: "btn-row",
                            button {
                                class: "btn btn-success",
                                r#type: "button",
                                onclick: move |_| {
                                    err_banner.set(None);
                                    spawn(async move {
                                        match fetch_json_post::<(), ActionResp>("/api/start_monitor", None).await {
                                            Ok(resp) if resp.ok => {
                                                if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                                                    if st.ok {
                                                        state_data.set(st);
                                                    }
                                                }
                                            }
                                            Ok(resp) => err_banner.set(Some(
                                                resp.error.unwrap_or_else(|| "启动监控失败".to_string()),
                                            )),
                                            Err(e) => err_banner.set(Some(e)),
                                        }
                                    });
                                },
                                "启动监控"
                            }
                            button {
                                class: "btn btn-secondary",
                                r#type: "button",
                                onclick: move |_| {
                                    err_banner.set(None);
                                    spawn(async move {
                                        match fetch_json_post::<(), ActionResp>("/api/stop_monitor", None).await {
                                            Ok(resp) if !resp.ok => {
                                                err_banner.set(Some(
                                                    resp.error.unwrap_or_else(|| "停止监控失败".to_string()),
                                                ));
                                            }
                                            Err(e) => err_banner.set(Some(e)),
                                            Ok(_) => {}
                                        }
                                        if let Ok(st) = fetch_json_get::<StateResp>("/api/state").await {
                                            if st.ok {
                                                state_data.set(st);
                                            }
                                        }
                                    });
                                },
                                "停止"
                            }
                        }
                        div { class: "info-box",
                            if st.monitoring {
                                span { class: "dot dot-on" }
                                "运行中"
                            } else {
                                span { class: "dot dot-off" }
                                "未启动"
                            }
                        }
                    }
                }

                // S7: 运行日志
                section { class: "section", id: "s7",
                    div { class: "card",
                        h2 { "运行日志" }
                        div { class: "log-box", "{logs.read().join(\"\\n\")}" }
                    }
                }
            }
        }
    }
}
