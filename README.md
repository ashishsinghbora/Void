<div align="center">

# ⚡ Void

**Lightweight, terminal- and Telegram-controlled edge agent orchestrator for Android (Termux) and Linux.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](requirements.txt)
[![Platform](https://img.shields.io/badge/Platform-Android_(Termux)_%7C_Linux-cyan?style=flat-square)](https://termux.dev)
[![RAM Cap](https://img.shields.io/badge/RAM_Cap-%3C%3D_2048_MB-emerald?style=flat-square)](#local-edge-models)
[![Control](https://img.shields.io/badge/Control-6--Hub_Telegram_UI_%2B_TUI-purple?style=flat-square)](#6-hub-telegram-control-center)

[Quick Install](#installation--quick-start) • [Architecture](#architecture) • [Telegram UI](#6-hub-telegram-control-center) • [Local Models](#local-edge-models) • [Security](#security--permissions) • [Testing](#testing)

</div>

---

## Overview

**Void** is a lightweight Python daemon for running local automation, Termux:API hardware actions, cloud-vault syncing, and optional small local models on Android (Termux) or Linux without heavy web frameworks. It exposes two interfaces:
- **Mobile-friendly terminal UI (`termux_void.py`)** via `void` / `void cli`.
- **Authenticated Telegram Bot (`telegram/`)** organized around a 6-hub inline menu (`hub_handlers.py`).

> **Maturity & license note:** Core modules and unit tests are implemented; security hardening items remain open in issues [#3](https://github.com/ashishsinghbora/Void/issues/3)–[#9](https://github.com/ashishsinghbora/Void/issues/9). A `LICENSE` file is **not yet present** in the repository root (previous README referenced Apache 2.0 — please confirm and commit the `LICENSE` file).

---

## Architecture

```mermaid
flowchart TD
    subgraph UI["Control Planes"]
        TUI["Mobile TUI\n(termux_void.py / bin/void)"]
        TG["Telegram Bot & Mini App\n(telegram/bot_app.py, bot_controller.py)"]
    end

    subgraph Core["Agent & Core Runtime"]
        Agent["ReAct Agent & Router\n(agents/, core/agent_engine.py)"]
        Exec["SecureCommandExecutor\n(core/command_executor.py — shell=False)"]
        Sec["Security Layer\n(security/sanitizer.py, vault, rate_limiter)"]
        Models["Model Manager\n(core/model_manager.py — < 2GB)"]
        Daemons["Background Daemons\n(daemons/service_runner.py)"]
    end

    subgraph Tools["Tools & Integrations"]
        Hardware["hardware, telephony, media, system,\nsocial_apps, mobile_actions (tools/)"]
        Modules["terminal_service, brain_sync, deep_links,\nnotification_watcher, scraper_vault (modules/)"]
        Ext["Dynamic Extensions\n(extensions/manager.py)"]
    end

    subgraph Storage["Local Persistence"]
        SQLite[("SQLite WAL\n(storage/sqlite_db.py)")]
        FS["~/.void/ (config.env, vault, brain, scripts)"]
    end

    TUI --> Agent
    TG --> Sec
    Sec --> Agent
    Agent --> Exec
    Agent --> Hardware
    Agent --> Modules
    Agent --> Models
    Exec --> Hardware
    Ext --> Agent
    Daemons --> Modules
    Agent --> SQLite
    Modules --> FS
```

---

## Technology Stack

| Layer | Technology | Implementation |
| :--- | :--- | :--- |
| Language | Python `>=3.10` | `app.py`, `bin/void`, `termux_void.py` |
| Telegram Control | `pyTelegramBotAPI >=4.12.0` | `telegram/` (polling, inline keyboards, Mini App server) |
| HTTP Client | `requests >=2.31.0` | Bot/model/scraper requests |
| Optional Crypto | `cryptography` (optional) | Accelerated AES-GCM (`pkg install python-cryptography` on Termux) |
| Persistence | SQLite (WAL mode) | `storage/sqlite_db.py`, `telegram/database/` |
| Android Bridge | Termux:API (F-Droid) | Subprocess arg-vector calls via `SecureCommandExecutor` (desktop fallback simulator) |
| Testing | `pytest >=8.0.0` | 25 test modules in `tests/` |

---

## Project Structure

```text
Void/
├── agents/                     # react_agent, prompt_processor, fallback_handler
├── bin/void                    # Unified CLI dispatcher
├── config/settings.py          # Config & RAM ceiling settings (2048 MB max)
├── core/                       # agent_engine, bot_setup, command_executor, event_bus,
│                               # fastfetch, lru_cache, media_vault, model_manager, simulator, types
├── daemons/                    # notification_daemon, routine_engine, service_runner
├── extensions/                 # base, manager
├── modules/                    # agent_workspace, brain_sync, deep_links, notification_watcher,
│                               # scraper_vault, terminal_service, vision_agent, voice_handler
├── security/                   # credential_vault, permissions, rate_limiter, sanitizer
├── storage/                    # log_pruner, repository, sqlite_db
├── telegram/
│   ├── database/               # SQLite WAL models & manager
│   ├── handlers/               # 6-hub menu, shell, vault, billing, security, telemetry, etc.
│   ├── middleware/             # auth, rate_limit
│   ├── services/               # cloud_vault, device_service, payment_service, tma_auth_service
│   └── webapp/                 # Telegram Mini App HTTP server
├── tools/                      # hardware, telephony, media, system, social_apps, mobile_actions, advanced_modules
├── tests/                      # Unit & integration tests
├── app.py                      # Daemon supervisor
├── install.sh                  # Bootstrap installer
├── requirements.txt
└── termux_void.py              # Mobile-adaptive TUI
```

---

## Installation & Quick Start

### One-Line Installer (Termux / Linux)

```bash
curl -sSL https://raw.githubusercontent.com/ashishsinghbora/Void/main/install.sh | bash
```

### Manual Setup

```bash
git clone https://github.com/ashishsinghbora/Void.git
cd Void
python3 -m pip install -r requirements.txt
```

### F-Droid Prerequisites (Android Hardware Features)
Install **Termux** and **Termux:API** from F-Droid (not the Play Store), open Termux:API once to wake its IPC service, and grant only the Android permissions you want to use (Camera, Storage, SMS, Location). Missing permissions fall back to desktop simulation mode where supported.

### Telegram Bot Setup Wizard

```bash
void setup-bot
```

Validates the bot token via `getMe`, auto-detects your Telegram User ID after you message the bot, sends a confirmation ping, and saves `~/.void/config.env` with `0600` permissions.

---

## 6-Hub Telegram Control Center

| Hub | Callback | Capabilities |
| :--- | :--- | :--- |
| **Screen & Touch** | `menu_screen` | Screen capture, `/tap`, `/swipe`, `/type`, hardware keyevents |
| **Vault & Brain** | `menu_vault` | Local `~/.void/vault/` & Telegram group sync (`/link_vault`, `/set_vault`) |
| **Terminal & SSH** | `menu_terminal` | OpenSSH (`sshd` port 8022) controls, IP discovery, `/sh <cmd>` |
| **Research & YouTube** | `menu_research` | Deep research triggers, note archival, article scraper |
| **Apps & Intents** | `menu_apps` | WhatsApp, Telegram, Maps, UPI, and Android Settings deep links |
| **Security & Interceptor** | `menu_security` | OTP watcher, call-screening, audit logs, rate limits, sessions |

Extensions can register buttons into any hub via `register_hub_extension()` in `telegram/handlers/hub_handlers.py`.

---

## Local Edge Models

`core/model_manager.py` enforces `MAX_MODEL_SIZE_MB = 2000.0` and `MAX_ALLOWED_RAM_MB = 2048` to reduce Android Low Memory Killer (LMK) pressure.

```bash
void models                 # List configured small GGUF models
void download qwen-0.5b     # Download model weights
void wizard                 # Guided setup based on available RAM
```

*(Note: verify actual model integrity verification — tracked in issue [#8](https://github.com/ashishsinghbora/Void/issues/8).)*

---

## Security & Permissions

- **No `shell=True` in command execution:** `SecureCommandExecutor` enforces argument vectors via `InputSanitizer.validate_arg_vector()`. The Telegram `/sh` handler (`telegram/handlers/shell_handlers.py`) was updated to parse via `shlex.split()`, validate vectors, run with `shell=False`, and escape triple backticks in output.
- **Credential storage:** Bot credentials live in `~/.void/config.env` (`0600`); optional `cryptography` accelerates vault encryption.
- **Open hardening items:** Tracked in issues [#3](https://github.com/ashishsinghbora/Void/issues/3) (destructive-command confirmation), [#4](https://github.com/ashishsinghbora/Void/issues/4) (RBAC), [#5](https://github.com/ashishsinghbora/Void/issues/5) (secret redaction in logs), [#6](https://github.com/ashishsinghbora/Void/issues/6) (session revocation), [#8](https://github.com/ashishsinghbora/Void/issues/8) (model integrity checks), and [#9](https://github.com/ashishsinghbora/Void/issues/9) (extension capabilities).
- **Safe usage:** Never expose Telegram bot tokens publicly; only authorize trusted admin User IDs.

---

## Testing

```bash
# Full suite (requires pyTelegramBotAPI installed for full bot controller tests)
python3 -m pytest

# Security unit tests only
python3 -m pytest tests/test_security.py -v
```

*(Pass count depends on installed optional dependencies such as `pyTelegramBotAPI`; run locally to confirm in your environment.)*

---

## License

Previous documentation stated **Apache License 2.0**, though no `LICENSE` file is currently committed at the repository root. Please add the `LICENSE` file to formalize licensing.
