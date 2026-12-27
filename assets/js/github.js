/* ==========================================================================
   VOID Website — Public GitHub REST API Client
   Cached in localStorage, zero tokens, graceful rate-limit & offline fallback
   ========================================================================== */

(function () {
  "use strict";

  const REPO = "ashishsinghbora/Void";
  const API_BASE = `https://api.github.com/repos/${REPO}`;
  const CACHE_KEY = "void_github_cache_v1";
  const CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes

  function readCache() {
    try {
      const raw = localStorage.getItem(CACHE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || !parsed.ts) return null;
      return parsed;
    } catch (_e) {
      return null;
    }
  }

  function writeCache(data) {
    try {
      localStorage.setItem(CACHE_KEY, JSON.stringify({ ts: Date.now(), data }));
    } catch (_e) {
      // Storage quota or private mode
    }
  }

  async function safeFetchJson(url) {
    const resp = await fetch(url, {
      headers: { Accept: "application/vnd.github+json" },
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return resp.json();
  }

  function setText(selector, value) {
    document.querySelectorAll(selector).forEach((el) => {
      el.textContent = value;
    });
  }

  function safeHttpsUrl(candidate, fallback) {
    try {
      const parsed = new URL(candidate || fallback);
      if (parsed.protocol === "https:" && parsed.hostname === "github.com") {
        return parsed.toString();
      }
    } catch (_e) {
      // fall through
    }
    return fallback;
  }

  function formatRelativeDate(iso) {
    try {
      const d = new Date(iso);
      return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    } catch (_e) {
      return "";
    }
  }

  function renderData(data, statusNote) {
    if (data.repo) {
      setText("[data-gh='stars']", String(data.repo.stargazers_count ?? "—"));
      setText("[data-gh='forks']", String(data.repo.forks_count ?? "—"));
      setText("[data-gh='issues']", String(data.repo.open_issues_count ?? "—"));
    }

    if (data.release && data.release.tag_name) {
      setText("[data-gh='release']", data.release.tag_name);
      setText("[data-gh='release-sub']", formatRelativeDate(data.release.published_at) || "Published");
    } else {
      setText("[data-gh='release']", "Pre-release");
      setText("[data-gh='release-sub']", "Active main branch");
    }

    const commitList = document.querySelector("[data-gh-commits]");
    if (commitList && Array.isArray(data.commits) && data.commits.length > 0) {
      commitList.innerHTML = "";
      data.commits.slice(0, 5).forEach((c) => {
        const msg = ((c.commit && c.commit.message) || "").split("\n")[0];
        const sha = (c.sha || "").slice(0, 7);
        const author = (c.author && c.author.login) || (c.commit && c.commit.author && c.commit.author.name) || "contributor";
        const date = c.commit && c.commit.author ? formatRelativeDate(c.commit.author.date) : "";
        const li = document.createElement("li");
        li.className = "commit-item";

        const left = document.createElement("div");
        const msgEl = document.createElement("div");
        msgEl.className = "commit-msg";
        msgEl.textContent = msg;
        const metaEl = document.createElement("div");
        metaEl.className = "commit-meta";
        metaEl.textContent = `${sha} • ${author}${date ? ` • ${date}` : ""}`;
        left.appendChild(msgEl);
        left.appendChild(metaEl);

        const link = document.createElement("a");
        link.setAttribute("href", safeHttpsUrl(c.html_url, `https://github.com/${REPO}/commits/main`));
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.className = "badge badge-cyan";
        link.textContent = "View";

        li.appendChild(left);
        li.appendChild(link);
        commitList.appendChild(li);
      });
    }

    const contribWrap = document.querySelector("[data-gh-contributors]");
    if (contribWrap && Array.isArray(data.contributors) && data.contributors.length > 0) {
      contribWrap.innerHTML = "";
      data.contributors.slice(0, 8).forEach((u) => {
        const a = document.createElement("a");
        a.className = "contrib-pill";
        a.setAttribute("href", safeHttpsUrl(u.html_url, `https://github.com/${REPO}/graphs/contributors`));
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        if (u.avatar_url) {
          const img = document.createElement("img");
          img.src = u.avatar_url;
          img.alt = u.login || "contributor";
          img.loading = "lazy";
          a.appendChild(img);
        }
        const span = document.createElement("span");
        span.textContent = `${u.login || "user"} (${u.contributions ?? 0})`;
        a.appendChild(span);
        contribWrap.appendChild(a);
      });
    }

    if (statusNote) {
      setText("[data-gh-status]", statusNote);
    }
  }

  async function init() {
    const hasTargets =
      document.querySelector("[data-gh]") ||
      document.querySelector("[data-gh-commits]") ||
      document.querySelector("[data-gh-contributors]");
    if (!hasTargets) return;

    const cached = readCache();
    if (cached && cached.data && Date.now() - cached.ts < CACHE_TTL_MS) {
      renderData(cached.data, "Cached from GitHub API");
      return;
    }

    try {
      const [repo, commits, contributors] = await Promise.all([
        safeFetchJson(API_BASE),
        safeFetchJson(`${API_BASE}/commits?per_page=5`),
        safeFetchJson(`${API_BASE}/contributors?per_page=8`),
      ]);

      let release = null;
      try {
        release = await safeFetchJson(`${API_BASE}/releases/latest`);
      } catch (_noRelease) {
        release = null;
      }

      const payload = { repo, release, commits, contributors };
      writeCache(payload);
      renderData(payload, "Live from GitHub REST API");
    } catch (_err) {
      if (cached && cached.data) {
        renderData(cached.data, "Offline / rate-limited — showing cached snapshot");
      } else {
        setText("[data-gh-status]", "GitHub API unavailable or rate-limited — view repository directly.");
      }
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
