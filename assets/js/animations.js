/* ==========================================================================
   VOID Website — Scroll Reveals & Interactive Architecture Inspector
   Lightweight and respects prefers-reduced-motion
   ========================================================================== */

(function () {
  "use strict";

  const ARCH_DETAILS = new Map([
    ["tui", {
      badge: "Control Plane",
      title: "Mobile TUI & Unified CLI",
      desc: "Interactive mobile-responsive terminal UI with single-key palette, persistent readline history, FastFetch telemetry, and unified CLI launcher.",
      files: ["termux_void.py", "bin/void", "core/fastfetch.py"],
    }],
    ["telegram", {
      badge: "Control Plane",
      title: "Authenticated Telegram Bot",
      desc: "Single-threaded polling bot (`threaded=False` for Termux OpenSSL stability) with fail-closed admin auth, tiered token-bucket rate limiting, and permanent 6-hub inline menus.",
      files: ["telegram/bot_controller.py", "telegram/handlers/hub_handlers.py", "telegram/handlers/menu_router.py"],
    }],
    ["tma", {
      badge: "Control Plane",
      title: "Telegram Mini App (Separate UI)",
      desc: "Zero-dependency stdlib HTTP server bound to loopback by default. Validates HMAC-SHA256 `initData`, issues short-lived Bearer session tokens, enforces origin-restricted CORS, and never uses privileged dev fallbacks.",
      files: ["telegram/webapp/server.py", "telegram/webapp/index.html", "telegram/services/tma_auth_service.py"],
    }],
    ["agent", {
      badge: "Core Runtime",
      title: "ReAct Agent & Router",
      desc: "Bounded reasoning-and-action loop with deterministic intent routing, LRU caching for repeated queries, and graceful fallback recovery when Android permissions are declined.",
      files: ["agents/react_agent.py", "agents/prompt_processor.py", "core/agent_engine.py"],
    }],
    ["security", {
      badge: "Security Layer",
      title: "Sanitizer, Vault & Rate Limiter",
      desc: "Whitelist input validation with symlink-safe `realpath` checks, secret redaction helper, AES-256-GCM credential vault (with HMAC-SHA256 counter-mode fallback), and fail-closed authorization.",
      files: ["security/sanitizer.py", "security/credential_vault.py", "security/rate_limiter.py", "security/permissions.py"],
    }],
    ["executor", {
      badge: "Core Runtime",
      title: "Secure Command Executor",
      desc: "Executes Termux and system binaries as strict argument vectors (`shell=False`) with sanitized environment variables, timeouts, bounded output, and automatic desktop simulation fallback.",
      files: ["core/command_executor.py", "core/simulator.py", "telegram/handlers/shell_handlers.py"],
    }],
    ["models", {
      badge: "Edge Intelligence",
      title: "Local Model Manager",
      desc: "Manages optional quantized local models strictly under 2000 MB with RAM-based recommendation, streaming downloads, and SHA-256 verification hooks.",
      files: ["core/model_manager.py", "config/settings.py"],
    }],
    ["extensions", {
      badge: "Extensibility",
      title: "Dynamic Extension Manager",
      desc: "Zero-default-extension startup. Validates plugin IDs, checks custom URLs, performs static AST safety screening, verifies optional SHA-256 hashes, and writes files atomically with `0600` permissions.",
      files: ["extensions/manager.py", "extensions/base.py"],
    }],
    ["daemons", {
      badge: "Background Runtime",
      title: "Daemons & Async Supervisor",
      desc: "Coordinates notification/OTP watching, routine scheduling, price-drop scraping, brain syncing, and optional CPU wake-lock management (`--no-wake-lock`).",
      files: ["daemons/service_runner.py", "utils/async_runner.py", "modules/notification_watcher.py"],
    }],
    ["tools", {
      badge: "Capabilities",
      title: "Android Hardware & App Tools",
      desc: "Hash-indexed `ToolStrategy` registry bridging battery, torch, camera, SMS/contacts, TTS, clipboard, location, Wi-Fi, deep links, and touch/key actions.",
      files: ["tools/registry.py", "tools/hardware.py", "tools/mobile_actions.py", "tools/system.py"],
    }],
    ["storage", {
      badge: "Persistence",
      title: "SQLite WAL Storage",
      desc: "Thread-local SQLite WAL databases with sliding-window log pruning for agent conversations, execution traces, telemetry, users, devices, sessions, and vault indices.",
      files: ["storage/sqlite_db.py", "storage/repository.py", "telegram/database/db_manager.py"],
    }],
    ["vault", {
      badge: "Cloud Sync",
      title: "Dual Brain & Group Vault",
      desc: "Bidirectional SHA-256-tracked sync between local `~/.void/brain/` + `~/.void/vault/` directories and an authorized private Telegram group with hashtag indexing.",
      files: ["telegram/services/cloud_vault.py", "modules/brain_sync.py", "modules/agent_workspace.py"],
    }],
  ]);

  // Interactive architecture node inspector
  const nodes = document.querySelectorAll("[data-arch-node]");
  const inspBadge = document.querySelector("[data-insp-badge]");
  const inspTitle = document.querySelector("[data-insp-title]");
  const inspDesc = document.querySelector("[data-insp-desc]");
  const inspFiles = document.querySelector("[data-insp-files]");

  function selectNode(key) {
    const info = ARCH_DETAILS.get(key);
    if (!info) return;
    nodes.forEach((n) => {
      const active = n.getAttribute("data-arch-node") === key;
      n.classList.toggle("active", active);
      n.setAttribute("aria-pressed", String(active));
    });
    if (inspBadge) inspBadge.textContent = info.badge;
    if (inspTitle) inspTitle.textContent = info.title;
    if (inspDesc) inspDesc.textContent = info.desc;
    if (inspFiles) {
      inspFiles.innerHTML = "";
      info.files.forEach((f) => {
        const li = document.createElement("li");
        li.textContent = f;
        inspFiles.appendChild(li);
      });
    }
  }

  if (nodes.length > 0) {
    nodes.forEach((btn) => {
      btn.addEventListener("click", () => {
        selectNode(btn.getAttribute("data-arch-node"));
      });
    });
    selectNode("agent");
  }

  // Subtle scroll reveal
  const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const reveals = document.querySelectorAll(".reveal");
  if (prefersReduced || !("IntersectionObserver" in window)) {
    reveals.forEach((el) => el.classList.add("visible"));
    return;
  }

  const revealObserver = new IntersectionObserver(
    (entries, obs) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("visible");
          obs.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.08 }
  );
  reveals.forEach((el) => revealObserver.observe(el));
})();
