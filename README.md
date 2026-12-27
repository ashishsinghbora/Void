<div align="center">

<img src="assets/images/void-banner.svg" alt="VOID — Versatile On-device Intelligent Daemon" width="100%">

# VOID

**Versatile On-device Intelligent Daemon — a lightweight, terminal- and Telegram-native local agentic automation platform for Android (Termux) and Linux.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](requirements.txt)
[![Platform](https://img.shields.io/badge/Platform-Android%20(Termux)%20%7C%20Linux-06b6d4?style=flat-square)](https://termux.dev)
[![Control](https://img.shields.io/badge/Control-6--Hub%20Telegram%20UI%20%2B%20TUI-8b5cf6?style=flat-square)](#telegram-control-center-6-hub-ui)
[![RAM Ceiling](https://img.shields.io/badge/Model%20Cap-%E2%89%A4%202000%20MB-10b981?style=flat-square)](#local-model-management)

[Overview](#overview) • [Features](#features) • [Architecture](#architecture) • [Installation](#termux-installation) • [Telegram Setup](#telegram-bot-setup) • [CLI & TUI](#terminal-interface--cli-commands) • [Local Models](#local-model-management) • [Security](#security-architecture) • [Docs Website](https://ashishsinghbora.github.io/Void/)

</div>

---

## Overview

**VOID** is a lightweight Python daemon designed to run local automation, Termux:API hardware actions, Telegram group cloud-vault syncing, background watchers, and optional small quantized local models on **Android (Termux)** and **Linux**.

Instead of relying on heavy web frameworks for the core daemon, VOID uses:
- **Mobile-adaptive Terminal UI (`termux_void.py`)** launched via `void` or `void cli`.
- **Authenticated Telegram Bot (`telegram/`)** organized around a permanent 6-Hub inline control center plus an optional **Telegram Mini App (`telegram/webapp/`)** served from a zero-dependency standard-library HTTP server.
- **Desktop Hardware Simulator (`core/simulator.py`)** so non-Termux Linux environments can develop and test hardware tools safely.

> **Repository status & license notice:** A `LICENSE` file is **not currently present** at the repository root (previous documentation referenced Apache 2.0 — please verify and add a `LICENSE` file before redistributing). Security hardening roadmap items remain tracked in issues [#3](https://github.com/ashishsinghbora/Void/issues/3)–[#14](https://github.com/ashishsinghbora/Void/issues/14).

---

## Features

- **Autonomous ReAct Agent (`agents/`, `core/agent_engine.py`)**: Bounded reasoning-and-action loop with deterministic heuristic routing, LRU intent caching (`core/lru_cache.py`), and graceful hardware error recovery.
- **6-Hub Telegram Control Center (`telegram/handlers/hub_handlers.py`)**: Inline menus for Screen & Touch, Vault & Brain, Terminal & SSH, Research & YouTube, Apps & Intents, and Security & Interceptor — with dynamic hub extension slots via `register_hub_extension()`.
- **Telegram Mini App (`telegram/webapp/`)**: Separate embedded Mini App dashboard backed by HMAC-SHA256 `initData` authentication and short-lived Bearer session tokens (loopback-bound by default).
- **Android Hardware & App Bridges (`tools/`)**: Flashlight, battery telemetry, vibration, brightness, volume, camera capture, TTS, audio recording, clipboard, location, Wi-Fi info, SMS/contacts/call logs (where Android permits), WhatsApp/Telegram/Maps/UPI deep links, and screen touch/key actions.
- **Dual Brain & Cloud Vault Sync (`telegram/services/cloud_vault.py`, `modules/brain_sync.py`)**: Mirrors `~/.void/brain/` and `~/.void/vault/` files and captured media into a paired private Telegram group with hashtag indexing (`#DOC`, `#NOTE`, `#SCREEN`, `#RESEARCH`, `#OTP`, `#MEDIA`, `#VOICE`, `#CODE`).
- **Remote OpenSSH & Bounded Shell (`modules/terminal_service.py`, `telegram/handlers/shell_handlers.py`)**: Manage Termux `sshd` (default port `8022`), discover interface IPs, and execute `/sh` commands with `shell=False`, sanitized environment variables, timeouts, and bounded output.
- **Background Daemons (`daemons/`, `modules/`)**: Notification/OTP watcher, routine cron scheduler, web price-drop scraper, and optional CPU wake-lock management (`--no-wake-lock`).
- **Zero-Default Extension System (`extensions/`)**: Starts with zero pre-bundled plugins; installs optional plugins on demand into `~/.void/extensions/` with plugin ID validation, optional SHA-256 verification, and static AST checks.
- **Local Small-Model Catalog (`core/model_manager.py`)**: Manages optional edge-sized GGUF/binary weights strictly under `2000 MB` with device RAM detection and interactive wizard.
- **SQLite WAL Persistence (`storage/`, `telegram/database/`)**: Thread-local WAL connections with sliding-window log pruning for conversations, execution logs, telemetry, clipboard history, notifications, users, devices, sessions, and vault metadata.

---

## Architecture

```mermaid
flowchart TD
    subgraph Interfaces["Control Planes"]
        TUI["Mobile TUI & CLI\n(termux_void.py / bin/void)"]
        TG["Telegram Bot\n(telegram/bot_controller.py)"]
        TMA["Telegram Mini App\n(telegram/webapp/server.py)"]
    end

    subgraph Security["Security & Config Layer"]
        CFG["Config & Env\n(config/settings.py, core/bot_setup.py)"]
        SAN["InputSanitizer\n(security/sanitizer.py)"]
        VAULT["CredentialVault\n(security/credential_vault.py)"]
        RL["Rate Limiter & Sessions\n(security/rate_limiter.py)"]
        AUTH["TMA HMAC Auth\n(telegram/services/tma_auth_service.py)"]
    end

    subgraph Runtime["Core Runtime"]
        AGENT["ReAct Agent & Router\n(agents/, core/agent_engine.py)"]
        EXEC["SecureCommandExecutor\n(core/command_executor.py)"]
        MODELS["ModelManager\n(core/model_manager.py)"]
        DAEMONS["Daemon Supervisor\n(daemons/service_runner.py)"]
        ASYNC["AsyncSupervisor\n(utils/async_runner.py)"]
        EXT["ExtensionManager\n(extensions/manager.py)"]
    end

    subgraph Capabilities["Tools & Modules"]
        TOOLS["Hardware, Telephony, Media,\nSystem, Social & Mobile Actions (tools/)"]
        MODS["Terminal, Brain Sync, Scraper,\nOTP Watcher, Vision, Voice (modules/)"]
        SIM["Desktop Simulator\n(core/simulator.py)"]
    end

    subgraph Persistence["Local & Cloud Persistence"]
        SQL["SQLite WAL\n(~/.void_agent.db)"]
        TGDB["Telegram Ecosystem DB\n(~/.void/telegram_ecosystem.db)"]
        FS["~/.void/ (config.env, brain, vault, models, scripts)"]
        CLOUD["Paired Telegram Group Vault"]
    end

    TUI --> AGENT
    TG --> RL --> AGENT
    TMA --> AUTH --> TOOLS
    CFG --> TG
    VAULT --> CFG
    AGENT --> SAN --> EXEC
    EXEC --> TOOLS
    EXEC -. "Non-Termux fallback" .-> SIM
    AGENT --> MODS
    AGENT --> MODELS
    EXT --> TOOLS
    DAEMONS --> MODS
    ASYNC --> MODS
    AGENT --> SQL
    TG --> TGDB
    MODS --> FS
    MODS --> CLOUD
```

---

## Technology Stack

Verified directly against [requirements.txt](requirements.txt) and repository source:

| Layer | Technology | Notes |
| :--- | :--- | :--- |
| Runtime | Python `>= 3.10` | `app.py`, `termux_void.py`, `bin/void` |
| Telegram Bot | `pyTelegramBotAPI >= 4.12.0` | Polling (`threaded=False` for Termux bionic OpenSSL stability), inline keyboards |
| HTTP Client | `requests >= 2.31.0` | Bot setup wizard, model downloads, extension fetching |
| Optional Crypto | `cryptography` | Accelerated AES-256-GCM in `security/credential_vault.py` (`pkg install python-cryptography` on Termux); counter-mode SHA-256 + HMAC-SHA256 fallback |
| Mini App Server | Python stdlib `http.server` | Zero extra web dependencies; loopback-bound by default |
| Persistence | SQLite (WAL mode) | `storage/sqlite_db.py` and `telegram/database/db_manager.py` |
| Android Bridge | Termux:API (F-Droid) | Subprocess arg-vector calls via `SecureCommandExecutor` |
| Testing | `pytest >= 8.0.0` | Automated unit and regression tests in `tests/` |
| Public Website | Static HTML / CSS / JS | GitHub Pages site at root (`index.html`, `assets/`, `documentation/`) |

---

## Directory Structure

```text
Void/
├── agents/                     # ReAct agent, prompt processor, fallback handler
├── assets/                     # Public website CSS, JS, and SVG visuals
│   ├── css/style.css
│   ├── js/                     # main.js, github.js, animations.js
│   └── images/void-banner.svg
├── bin/void                    # Unified CLI launcher
├── config/settings.py          # VoidConfig singleton, RAM ceiling (2048 MB), config.env
├── contributing/               # Public website contribution guide page
├── core/                       # agent_engine, bot_setup, command_executor, event_bus,
│                               # fastfetch, lru_cache, media_vault, model_manager,
│                               # simulator, types
├── daemons/                    # notification_daemon, routine_engine, service_runner
├── documentation/              # Public website documentation pages
├── extensions/                 # ExtensionPlugin base class & ExtensionManager
├── handlers/                   # Root re-export package for telegram/handlers
├── modules/                    # agent_workspace, brain_sync, deep_links,
│                               # notification_watcher, scraper_vault, terminal_service,
│                               # vision_agent, voice_handler
├── security/                   # credential_vault, permissions, rate_limiter, sanitizer
├── storage/                    # sqlite_db, repository, log_pruner
├── telegram/
│   ├── bot_app.py              # Combined bot + Mini App supervisor
│   ├── bot_controller.py       # Authenticated Telegram controller (fail-closed)
│   ├── database/               # SQLite WAL models & manager
│   ├── handlers/               # 6-hub UI, shell, vault, billing, settings, security, etc.
│   ├── middleware/             # auth, rate_limit
│   ├── services/               # cloud_vault, device_service, payment_service, tma_auth_service
│   ├── utils/safe_telegram.py  # Safe Markdown dispatcher with plain-text fallback
│   └── webapp/                 # Separate Telegram Mini App server & UI
├── tests/                      # Unit, integration, and security regression tests
├── tools/                      # hardware, telephony, media, system, social_apps,
│                               # mobile_actions, advanced_modules, registry
├── utils/async_runner.py       # Dedicated background asyncio supervisor
├── .github/workflows/          # CI tests & GitHub Pages deployment
├── app.py                      # Main daemon supervisor
├── conftest.py                 # pytest sys.path setup
├── index.html                  # Public GitHub Pages landing page
├── install.sh                  # Termux / Linux bootstrap installer
├── requirements.txt
├── termux_needle.py            # Backward-compatibility wrapper for termux_void.py
└── termux_void.py              # Mobile-adaptive interactive TUI
```

---

## Termux Installation

### 1. Install Termux & Termux:API from F-Droid

Install **both** apps from F-Droid (avoid mixing Google Play Store builds due to signature mismatches):
- Termux: <https://f-droid.org/packages/com.termux/>
- Termux:API: <https://f-droid.org/packages/com.termux.api/>

Open **Termux:API** once from your app drawer so Android wakes its IPC service, then grant only the optional hardware permissions you actually want (Camera, Storage, SMS, Contacts, Location, Microphone).

### 2. Run the Bootstrap Installer

```bash
curl -sSL https://raw.githubusercontent.com/ashishsinghbora/Void/main/install.sh | bash
```

What `install.sh` does:
1. Installs Termux prerequisites (`termux-api`, `python`, `git`, `clang`, `libffi`, `openssl`, `jq`, `curl`, `coreutils`, and pre-built `python-cryptography`).
2. Clones (or updates) the repository into `~/void`.
3. Creates `~/void/.venv` with `--system-site-packages` and installs `requirements.txt`.
4. Symlinks `bin/void` to `$PREFIX/bin/void`.
5. Runs a lightweight import verification check.

---

## Linux Installation

```bash
git clone https://github.com/ashishsinghbora/Void.git
cd Void
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
chmod +x bin/void
```

You can also run the installer directly on Linux (`bash install.sh`). When Termux binaries are absent, `core/simulator.py` automatically simulates Android hardware calls for development and testing.

Optional symlink into your `PATH`:

```bash
ln -sf "$(pwd)/bin/void" ~/.local/bin/void
```

---

## Configuration

VOID stores runtime configuration in `~/.void/config.env` written atomically with `0600` owner-only permissions.

| Variable | Description | Default |
| :--- | :--- | :--- |
| `TELEGRAM_TOKEN` / `TELEGRAM_BOT_TOKEN` | Telegram Bot API token from `@BotFather` | `""` |
| `ADMIN_TELEGRAM_ID` / `TELEGRAM_ADMIN_IDS` | Comma-separated whitelisted numeric Telegram User IDs | `""` (fail-closed) |
| `TELEGRAM_VAULT_GROUP_ID` | Numeric chat ID of the paired private Cloud Vault group | unset |
| `VOID_ACTIVE_MODEL` | Active catalog model ID (e.g. `smollm-135m`, `qwen-0.5b`) | `qwen-0.5b` (fallback heuristic if absent) |
| `VOID_MAX_RAM_MB` | Memory ceiling clamped to `<= 2048` MB | `500` |
| `VOID_EXTENSIONS_DIR` | Directory scanned for user-installed plugins | `~/.void/extensions` |
| `VOID_MODELS_DIR` | Directory holding local model weights | `~/.void/models` |
| `VOID_NO_WAKE_LOCK` | Set to `1` to disable Termux CPU wake-lock | `0` |
| `VOID_TMA_HOST` | Bind host for the Telegram Mini App HTTP server | `127.0.0.1` |
| `VOID_ALLOWED_ORIGINS` | Comma-separated extra trusted CORS origins for TMA | Telegram Web origins + loopback |
| `VOID_ALLOW_AUTO_ADMIN` | Explicitly opt in to first-caller admin pairing (`1`) | `0` (disabled) |

For encrypted secret storage (instead of plaintext env vars), use `CredentialVault` (`~/.void_vault.enc`) and pass `--vault-pass <passphrase>` to `void start`.

---

## Telegram Bot Setup

Run the interactive setup wizard:

```bash
void setup-bot
```

The wizard:
1. Validates the token format and checks it via Telegram's `getMe` API.
2. Listens briefly via `getUpdates` for you to message your bot and auto-detects your numeric User ID.
3. Sends a confirmation ping.
4. Saves credentials atomically to `~/.void/config.env` (`0600`) while preserving existing model/vault keys.

> **Security note:** `AuthenticatedTelegramController` fails closed when no admin ID is configured — unauthorized callers are rejected rather than auto-promoted to admin.

Start the daemon and bot:

```bash
void start          # Foreground
void start-bg       # Background daemon (writes ~/.void.pid and ~/.void.log)
void stop           # Stop background daemon
void status         # Check PID, RSS memory, and FastFetch telemetry
```

Flags supported by `app.py` / `void start`:
- `--telegram <token>`
- `--admin-id <id>`
- `--no-daemons`
- `--no-wake-lock`
- `--vault-pass <key>`
- `--setup`

---

## Terminal Interface & CLI Commands

### Unified CLI (`bin/void`)

| Command | Description |
| :--- | :--- |
| `void` / `void cli` | Launch interactive mobile-adaptive TUI (`termux_void.py`) |
| `void fastfetch` | Display ASCII/Unicode system & edge telemetry |
| `void setup-bot` | Run interactive Telegram bot setup wizard |
| `void setup-model` | Run interactive local LLM setup wizard with RAM detection |
| `void models` | List installed local model weights & catalog |
| `void plugins list` | List active extensions |
| `void plugins search [query]` | Search the community plugin catalog |
| `void plugins install <id>` | Install and verify a plugin into `~/.void/extensions/` |
| `void plugins remove <id>` | Unload and remove an installed plugin |
| `void vault [status\|backup\|files\|set <group_id>]` | Manage Telegram group Cloud Vault |
| `void start [options]` | Start daemon supervisor + Telegram bot (foreground) |
| `void start-bg [options]` | Start background daemon |
| `void stop` | Stop background daemon |
| `void status` | Display running status, RSS memory, and FastFetch summary |
| `void test` | Run `pytest -v` |
| `void clean` | Run safe storage cleaner (`CleanStorageStrategy`) |
| `void permissions` | Show Android permission status & privacy policy report |
| `void update` | Pull `origin main` and sync `requirements.txt` |
| `void help` | Show CLI help |

### Interactive TUI Quick Palette (`termux_void.py`)

| Key | Action | Key | Action |
| :--- | :--- | :--- | :--- |
| `1` | Toggle Flashlight | `7` | Audit Logs |
| `2` | Battery Status | `8` | Security Dashboard |
| `3` | Camera Snap | `9` | Local LLMs |
| `4` | FastFetch Telemetry | `0` | Bot Hub |
| `5` | Extensions Store | `V` | Cloud Vault |
| `6` | Clean Disk | `W` | LLM Wizard |
| `X` | Remote SSH | `S` | Screenshot |
| `Q` | Exit TUI | | |

Inside the TUI you can also run slash commands (`/help`, `/fastfetch`, `/torch`, `/battery`, `/photo`, `/clean`, `/sh <cmd>`, `/ssh [up|down]`, `/ram [mb]`, `/plugins`, `/logs`, `/security`, `/models`, `/wizard`, `/download <id>`, `/vault`, `/screenshot`, `/bot`, `/clear`, `/exit`) or type natural language directives.

---

## Available Commands (Telegram Bot)

### 6-Hub Inline Control Center

| Hub | Callback | Capabilities |
| :--- | :--- | :--- |
| **Screen & Touch** | `menu_screen` | UI inspection, tap/swipe/type shortcuts, Home/Back/Recents keys |
| **Vault & Brain** | `menu_vault` | Sync phone brain, pair group vault, agent profile, history, scripts |
| **Terminal & SSH** | `menu_terminal` | OpenSSH start/stop, IP discovery, FastFetch, uptime |
| **Research & YouTube** | `menu_research` | YouTube queries/notes, price-drop watches, web research guide |
| **Apps & Intents** | `menu_apps` | UPI fast pay, Maps, flashlight, battery, vibrate, storage clean |
| **Security & Interceptor** | `menu_security` | Latest OTP lookup, call-screen log, security dashboard, clean storage |

### Direct Bot Slash Commands

| Category | Commands |
| :--- | :--- |
| Core & Navigation | `/start`, `/help`, `/menu`, `/status`, `/fastfetch`, `/devices`, `/clear`, `/reset` |
| AI & Workspace | `/ai <query>`, `/chat`, `/ask`, `/void`, `/agent`, `/brain`, `/history`, `/tasks`, `/skills`, `/capabilities`, `/scripts`, `/workspace`, `/run_script <name>` |
| Shell, SSH & Compute | `/sh <cmd>`, `/shell <cmd>`, `/bash <cmd>` (`shell=False`), `/ssh [start\|stop\|setpass <pwd>]`, `/ram [mb]` |
| Hardware & Screen | `/battery`, `/torch`, `/photo`, `/screenshot`, `/screen`, `/tap <x> <y>`, `/swipe <x1> <y1> <x2> <y2> [ms]`, `/type <text>`, `/key <KEY>`, `/clean` |
| Apps & Deep Links | `/search <app> <query>`, `/settings_open [screen]` |
| Cloud Vault | `/vault`, `/cloud_vault`, `/link_vault`, `/bind_vault`, `/set_vault <id\|link\|@user>`, `/vault_files [category]` |
| Models & Plugins | `/models`, `/setup_model`, `/download <model_id>`, `/extensions`, `/plugins` |
| Security & Billing | `/security`, `/logs`, `/billing`, `/plans`, `/subscribe` |

---

## Hardware Integrations

All hardware integrations are implemented as `ToolStrategy` classes under `tools/`:

- **Hardware (`tools/hardware.py`)**: battery status, torch, vibration, brightness, volume get/set.
- **Telephony (`tools/telephony.py`)**: SMS send/list, calls, contacts, call logs, device telephony info.
- **Media (`tools/media.py`)**: front/rear camera photo capture, TTS, audio recording start/stop, Android share sheet.
- **System (`tools/system.py`)**: toast, notification, clipboard get/set, location, Wi-Fi info/scan, file download, fingerprint auth, app open, storage cleanup.
- **Social & Deep Links (`tools/social_apps.py`, `modules/deep_links.py`)**: WhatsApp, Telegram, social profiles, installed app launcher, YouTube/Maps/UPI intents.
- **Mobile Actions (`tools/mobile_actions.py`)**: tap, swipe, keyevent, text input, Android settings screens, in-app search, screen capture (with Android 14/15 SELinux limitation notices).

Inspect live optional permission status anytime with:

```bash
void permissions
```

---

## Local Model Management

`core/model_manager.py` keeps the catalog strictly under `MAX_MODEL_SIZE_MB = 2000.0` and enforces `MAX_ALLOWED_RAM_MB = 2048` in `config/settings.py`:

| Model ID | Name | Est. Size | Min RAM |
| :--- | :--- | :--- | :--- |
| `needle-compact` | Needle-Edge-Vector-Weights | 28.5 MB | 256 MB |
| `smollm-135m` | SmolLM-135M-Instruct-Q4 | 85.0 MB | 512 MB |
| `qwen-0.5b` | Qwen2.5-0.5B-Instruct-Q4 | 350.0 MB | 1500 MB |
| `llama-3.2-1b` | Llama-3.2-1B-Instruct-Q4 | 850.0 MB | 2500 MB |
| `smollm2-1.7b` | SmolLM2-1.7B-Instruct-Q4 | 1050.0 MB | 3500 MB |
| `qwen2.5-1.5b` | Qwen2.5-1.5B-Instruct-Q4 | 1150.0 MB | 4000 MB |

CLI usage:

```bash
void models        # Inspect catalog and installed files
void setup-model   # Interactive RAM-aware selection & download wizard
```

In Telegram or the TUI, download directly with `/download <model_id>` (e.g. `/download smollm-135m`).

> **Integrity note:** `ModelManager.download_model()` supports SHA-256 verification when a catalog hash is populated. Populating pinned checksums for all catalog entries is tracked in issue [#8](https://github.com/ashishsinghbora/Void/issues/8).

---

## Extension System

VOID launches with **zero default extensions**. Optional plugins live in `~/.void/extensions/` and inherit from `extensions.base.ExtensionPlugin`.

Built-in catalog (`COMMUNITY_CATALOG` in `extensions/manager.py`):
- `crypto_tracker` — live cryptocurrency price lookup (`track_crypto`)
- `github_monitor` — GitHub repository stats (`monitor_github`)
- `weather_brief` — weather lookup via `wttr.in` (`get_weather`)

```bash
void plugins search
void plugins install github_monitor
void plugins list
void plugins remove github_monitor
```

Before writing/loading a plugin file, `ExtensionManager` validates the plugin ID (`^[a-z0-9][a-z0-9_-]{0,63}$`), enforces path containment inside `~/.void/extensions/`, validates custom URLs (`http`/`https`), runs static AST checks rejecting `eval`, `exec`, `compile`, `__import__`, `os.system`, `os.popen`, and `subprocess(..., shell=True)`, checks SHA-256 when provided, and writes atomically with `0600` permissions.

---

## Cloud Vault and Synchronization

1. Create a private Telegram group and add your bot as an administrator.
2. Inside the group, send `/link_vault` (from an authorized admin account).
3. VOID persists the group ID to SQLite and `~/.void/config.env` (`0600`).
4. Local files in `~/.void/brain/` and `~/.void/vault/` are hashed with SHA-256 and mirrored automatically by `BrainSyncService` with searchable hashtags.

Manual CLI commands:

```bash
void vault status
void vault backup
void vault files
void vault set -1001234567890
```

Incoming cloud filenames are sanitized via `os.path.basename()` and verified with `os.path.realpath()` containment before writing locally. Unauthorized group additions are ignored.

---

## Security Architecture

- **No shell invocation in Telegram `/sh`:** Both `telegram/handlers/shell_handlers.py` and the removed duplicate in `core_handlers.py` are consolidated onto `SecureCommandExecutor.run_bounded()` using `shlex.split()`, `InputSanitizer.validate_arg_vector()`, `shell=False`, sanitized environment variables (secrets stripped), timeout, and output size capping.
- **Fail-closed Telegram auth:** `AuthenticatedTelegramController` rejects callers when `ADMIN_TELEGRAM_ID` is unset unless `VOID_ALLOW_AUTO_ADMIN=1` is explicitly enabled.
- **Hardened Telegram Mini App (`telegram/webapp/server.py`):**
  - Privileged `dev_mode` fallback removed; empty `init_data` returns HTTP `401`.
  - Validated HMAC-SHA256 `initData` (with freshness and future-timestamp checks) exchanges for a short-lived Bearer session token.
  - `/api/telemetry`, `/api/devices`, `/api/actions`, and `/api/billing/create-invoice` require authentication and derive `user_id` server-side.
  - CORS restricted to trusted origins (`VOID_ALLOWED_ORIGINS` + Telegram Web + loopback); wildcard `*` removed.
  - Binds to `127.0.0.1` by default, enforces a `64 KB` body limit, and applies per-IP rate limiting.
- **Symlink-safe path validation:** `InputSanitizer.validate_file_path()` uses `os.path.realpath()`.
- **Encrypted local vault:** `security/credential_vault.py` uses AES-256-GCM when `cryptography` is installed, with a counter-mode SHA-256 + HMAC-SHA256 fallback, atomic `0600` writes, and PBKDF2-HMAC-SHA256 key derivation (`100,000` iterations).
- **SSRF & secret redaction guards:** `ScraperVaultService` validates URLs as `http`/`https`; `NotificationWatcher` redacts OTP values from logs; `InputSanitizer.redact_secrets()` masks tokens/keys/OTPs.
- **Payment integrity:** `PaymentService` validates invoice ownership, expiration (`24h`), currency/price minimums, and charge-ID idempotency.

See [security/](security/) on the docs website and the open hardening issues listed in [Roadmap](#roadmap).

---

## Testing

```bash
# Syntax check all Python files
python3 -m compileall -q .

# Full test suite (requires pyTelegramBotAPI from requirements.txt for full bot UI tests)
python3 -m pytest -v

# Security & regression tests only
python3 -m pytest tests/test_security.py tests/test_security_regressions.py -v
```

> Results depend on installed dependencies (e.g. `pyTelegramBotAPI`). Always run locally or in CI to verify in your environment.

---

## Benchmarks

VOID is designed around mobile memory constraints, **not** fabricated marketing numbers. No verified 24-hour stability or cross-device benchmark dataset is published yet (tracked in issues [#11](https://github.com/ashishsinghbora/Void/issues/11) and [#12](https://github.com/ashishsinghbora/Void/issues/12)).

Design targets enforced in code:
- **Daemon RSS target:** `< 30 MB` (displayed dynamically in `void status` / `void fastfetch`).
- **Model size ceiling:** `<= 2000.0 MB` (`MAX_MODEL_SIZE_MB` in `core/model_manager.py`).
- **RAM profile ceiling:** `<= 2048 MB` (`MAX_ALLOWED_RAM_MB` in `config/settings.py`).

To measure actual RSS in your own environment:

```bash
void status
# or inspect ru_maxrss directly:
python3 -c "import resource, app; print(round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2), 'MB')"
```

---

## Roadmap

Tracked directly in GitHub Issues:

- [#3](https://github.com/ashishsinghbora/Void/issues/3) — Confirmation workflow for destructive commands
- [#4](https://github.com/ashishsinghbora/Void/issues/4) — Role-based access control (RBAC) for Telegram users
- [#5](https://github.com/ashishsinghbora/Void/issues/5) — Global log redaction filter for secrets and credentials
- [#6](https://github.com/ashishsinghbora/Void/issues/6) — Telegram session revocation and device session management
- [#7](https://github.com/ashishsinghbora/Void/issues/7) — Comprehensive Telegram authentication regression suite
- [#8](https://github.com/ashishsinghbora/Void/issues/8) — Pinned integrity verification (SHA-256) for local model files
- [#9](https://github.com/ashishsinghbora/Void/issues/9) — Capability-based permissions for extensions
- [#10](https://github.com/ashishsinghbora/Void/issues/10) — Configurable timeout for agent task execution
- [#11](https://github.com/ashishsinghbora/Void/issues/11) — Automated memory-leak detection for long-running daemon
- [#12](https://github.com/ashishsinghbora/Void/issues/12) — 24-hour daemon stability benchmark
- [#13](https://github.com/ashishsinghbora/Void/issues/13) — Versioned SQLite database migrations
- [#14](https://github.com/ashishsinghbora/Void/issues/14) — Deterministic conflict resolution for Brain Vault sync

---

## Contributing

Contributions are welcome. Please read the [Contributing Guide](contributing/index.html) and follow this workflow:

1. Fork the repository and create a branch from `main` (e.g. `fix/my-change` or `feat/my-feature`).
2. Keep changes minimal, scoped, and covered by `pytest` tests.
3. Run `python3 -m compileall -q .` and `python3 -m pytest -v`.
4. Open a pull request against `main` describing the change, verification steps, and security impact.

---

## Troubleshooting

- **Telegram bot ignores all messages:** Confirm `ADMIN_TELEGRAM_ID` is set in `~/.void/config.env` (`void setup-bot`). VOID fails closed when no admin ID is configured.
- **Termux:API commands hang or time out:** Ensure **both** Termux and Termux:API were installed from F-Droid, open Termux:API once, and grant the specific permission in Android Settings.
- **`cryptography` fails to build via pip on Termux:** Install the pre-compiled package instead: `pkg install python-cryptography`.
- **Bot UI tests fail with `NoneType` markup errors:** Install `pyTelegramBotAPI` (`python3 -m pip install -r requirements.txt`).
- **Mini App returns `401 Unauthorized`:** Open the Mini App inside Telegram so valid `initData` is supplied; unauthenticated browser access is intentionally rejected.
- **Pipes or redirects fail in `/sh`:** `/sh` executes commands directly with `shell=False` for safety. Use single commands with arguments, or create a script in `~/.void/scripts/` and run it via `/run_script`.

---

## License

No `LICENSE` file is currently committed at the repository root. Earlier versions of this README referenced **Apache License 2.0**, which should be confirmed and added as a root `LICENSE` file to formalize licensing.

Engineered by [Ashish Singh Bora](https://github.com/ashishsinghbora).
