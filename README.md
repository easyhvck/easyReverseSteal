# easyReverseSteal

A TRON counter-sweeper tool that leverages `AccountPermissionUpdate` to take over permissions on a compromised wallet and uses an automated USDT bait loop to harvest TRX funded by attacker sweeper bots.

> **Disclaimer:** This is primarily theoretical and relies on logic flaws in the attacker's sweeper bot. In practice, TRX funded for the permission update may be swept before the permission-change transaction lands on-chain. More background: https://easyhvckcash.auths.cloud/notes/first-time-hacked

## Real-World Case

After a mnemonic phrase leaked, an attacker's automated sweeper bot drained the wallet within 3 seconds:

**Victim deposits USDT:**
```text
from:   TAJf7yQ881uyhVuCK9QAd2LkKfAti4GAJj
to:     TYCBsKvJSrLoj6pudJCLFNFYdBcntNP1gU
txid:   a4e19c3631cdf126d7ae488284edfc0dd638a2f3c207d23bd6b96ab0a85b5cb46
time:   10/13/2026 00:05:24
amount: 300 USDT-TRC20
```

**Attacker funds TRX (for USDT transfer energy fees):**
```text
from:   TFqwVcVCrk3gTN6uTzxctiTz59TmDd2Bes
to:     TAJf7yQ881uyhVuCK9QAd2LkKfAti4GAJj
txid:   85792074cd29e043205b42368da545f8b9927f1094a00a019fb8605200a67428
time:   10/13/2026 00:05:27 (+3s)
amount: 14 TRX
```

**Attacker steals USDT:**
```text
from:   TAJf7yQ881uyhVuCK9QAd2LkKfAti4GAJj
to:     TFqwVcVCrk3gTN6uTzxctiTz59TmDd2Bes
txid:   ca8c765a46082c4334a98d70e452956b1ce782ca6b84ec502b8529720cea9a65
time:   10/13/2026 00:05:27 (same second)
amount: 300 USDT-TRC20
```

**Attacker sweeps remaining TRX:**
```text
from:   TAJf7yQ881uyhVuCK9QAd2LkKfAti4GAJj
to:     TFqwVcVCrk3gTN6uTzxctiTz59TmDd2Bes
txid:   1f71f949f6c600af8660f1852271227f72596c62aa16d5c113f0a826fbbf2d15
time:   10/13/2026 00:05:30 (+3s)
amount: 6.5715 TRX
```

**Key observations:**
- The attacker address `TFqwVcVCrk3gTN6uTzxctiTz59TmDd2Bes` executed many similar 10–30 USDT sweeps, confirming a bulk automated sweeper bot.
- Only 3 seconds elapsed between USDT arrival and theft; the bot automatically sent 14 TRX to cover energy fees.
- The bot's minimum trigger threshold appeared to be around 10 USDT.

## How It Works

Every TRON account has `owner` and `active` permissions, controlled by the address itself by default. An `AccountPermissionUpdate` transaction reassigns both permissions to a different address. Once confirmed on-chain, any transaction signed with the old private key is rejected by the network.

The strategy has two phases:

**Phase 1: Permission Front-Running**

Generate a new safe wallet, fund the compromised wallet with TRX, and immediately broadcast an `AccountPermissionUpdate` transaction concurrently across multiple TRON nodes to maximize front-running success. Once confirmed, the attacker's private key can no longer spend from the account.

**Phase 2: Bait Loop**

After permissions are locked to the safe wallet, deposit a small amount of USDT as bait into the compromised wallet. If the sweeper bot detects the USDT without re-checking account permissions, it automatically sends TRX (~14 TRX) for gas, while its subsequent USDT transfer fails due to an invalid signature. The monitor loop immediately sweeps the attacker's TRX to the safe wallet, recovers the bait USDT, waits through a cooldown, and repeats.

## Features

- **Safe wallet generation** — BIP39 mnemonic generation kept strictly in trusted host memory.
- **Compromised wallet import** — Supports BIP44 multi-account derivation paths (compatible with OKX / MetaMask / TronLink).
- **One-click permission takeover** — Multi-node concurrent broadcast with automatic on-chain verification.
- **Automated bait loop** — Stake & delegate energy -> deposit bait USDT -> monitor incoming TRX -> sweep TRX -> recover USDT -> cooldown and repeat.
- **Real-time balance monitor** — 1-second polling; automatically sweeps TRX when balance exceeds 5 TRX.
- **Cost & PnL panel** — Tracks permission update fees, staked energy, gas spent, and harvested TRX in real time.
- **Web console (Dioxus 0.7 Web)** — Step-by-step sidebar navigation paired with the full operational workspace.
- **Four-zone OS sandbox isolation** — Trusted `local-host` handles signing, Turso WAL persistence, and allowlisted TRON egress, while untrusted `local-sandbox` runs inside `sandbox-exec` (macOS) or `bwrap` (Linux) with zero direct internet access and no access to private keys or secrets.

## Usage

### Prerequisites

- Python 3.10+ (standard library only)
- Rust toolchain (`cargo` / `rustc`) with the `wasm32-unknown-unknown` target
- Dioxus CLI (`dx`)
- macOS (`sandbox-exec`) or Linux (`bubblewrap` / `bwrap`)
- Network access to TRON public RPC nodes (`api.trongrid.io`, `api.tronstack.io`, `tron-rpc.publicnode.com`)

### Setup

```bash
git clone https://github.com/easyHvckCash/easyReverseSteal.git
cd easyReverseSteal
```

Update `project.json` to match your environment:
- `local.listen`: Local loopback bind address (default `127.0.0.1:9013`).
- `local.build_at`: External directory for Rust / Dioxus build artifacts.
- `local.secrets_path` or `local.secrets_path_project` (mutually exclusive): Pre-existing external directory storing the Turso database and backups.

### Run

Start (builds release binaries and WebAssembly UI, backs up DB, and launches sandboxed services):

```bash
python3 main.py
```

Open `http://127.0.0.1:9013` in your browser.

Stop all services cleanly:

```bash
python3 main.py --stop
```

### Workflow

1. **Generate Safe Wallet** — Back up the generated mnemonic phrase offline (never persisted to disk).
2. **Fund TRX** — Send TRX to the safe wallet (minimum 102 TRX, 300 TRX recommended).
3. **Import Compromised Wallet** — Enter the leaked mnemonic and pick the matching account index.
4. **Transfer Permissions** — Broadcast the permission takeover and wait for on-chain confirmation.
5. **Start Bait Loop** — Configure bait USDT amount and cooldown interval, then start automation.
6. **Monitor Logs & PnL** — Track live execution logs, balances, and net profit.

## Cost Breakdown

| Item | Amount | Recoverable |
|------|--------|-------------|
| Permission update fee | 100 TRX | No |
| Transfer buffer | 2 TRX | Remains in compromised wallet |
| Energy staking | ~200 TRX | Yes (via unstaking) |
| Bait USDT per round | Custom | Yes (reused across rounds) |

Each successful round yields roughly 14 TRX (the gas funded by the bot), depending on the attacker bot's configuration.

## Risk Disclaimer

- Permission takeover is a race against the attacker's bot and may fail; TRX sent during a failed attempt can be lost.
- If the attacker's bot detects permission changes and blacklists the address, the bait loop will stop generating returns.
- This tool is intended strictly for recovering or defending your own compromised wallets. Only use it on accounts whose mnemonic you lawfully own.
- Consider pursuing parallel recovery options such as law enforcement reports, Tether freeze requests, and on-chain fund tracing.

## Technical Details

- **Multi-node concurrent broadcasting**: Dispatches signed transactions simultaneously to TronGrid, TronStack, and PublicNode.
- **Strict egress proxy**: Host-side domain allowlist, private IPv4/IPv6 SSRF blocking, DNS pinning, and disabled redirects.
- **Energy delegation**: Stakes TRX on the safe wallet and delegates energy to the compromised wallet to minimize USDT transfer fees.
- **Pre-flight checks**: Verifies balances and current owner permissions before broadcasting to avoid wasted fees.
- **Process & memory isolation**: Plaintext mnemonics and private keys are terminated directly in `local-host` and never traverse `local-sandbox` or hit disk/logs.

## Project Structure

```text
easyReverseSteal/
├── main.py                      # Unified build, backup, sandbox launch & stop entry point
├── project.json                 # Local runtime, build, and external secrets configuration
├── sec_desc.json                # Security architecture and threat model manifest
├── local/
│   ├── sandbox/
│   │   └── profile.sb           # macOS sandbox-exec isolation profile
│   └── run/
│       └── source_code/         # Rust workspace (shared, host/func, sandbox/func, sandbox/font)
└── README.md
```

## License

MIT
