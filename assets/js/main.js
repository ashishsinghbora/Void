/* ==========================================================================
   VOID Website — Core UI Interactions
   Mobile drawer, clipboard copy, tabs, documentation search
   ========================================================================== */

(function () {
  "use strict";

  // 1. Mobile navigation drawer
  const toggleBtn = document.querySelector("[data-menu-toggle]");
  const drawer = document.querySelector("[data-mobile-drawer]");
  if (toggleBtn && drawer) {
    const closeDrawer = () => {
      drawer.classList.remove("open");
      toggleBtn.setAttribute("aria-expanded", "false");
      document.body.style.overflow = "";
    };
    toggleBtn.addEventListener("click", () => {
      const isOpen = drawer.classList.toggle("open");
      toggleBtn.setAttribute("aria-expanded", String(isOpen));
      document.body.style.overflow = isOpen ? "hidden" : "";
    });
    drawer.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", closeDrawer);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && drawer.classList.contains("open")) {
        closeDrawer();
      }
    });
  }

  // 2. Copy-to-clipboard buttons
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const selector = btn.getAttribute("data-copy-target");
      const target = selector ? document.querySelector(selector) : null;
      if (!target) return;
      const text = (target.textContent || "").trim();
      const origLabel = btn.textContent;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
        }
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = origLabel;
          btn.classList.remove("copied");
        }, 1600);
      } catch (_err) {
        btn.textContent = "Failed";
        setTimeout(() => {
          btn.textContent = origLabel;
        }, 1600);
      }
    });
  });

  // 3. Accessible tabs
  document.querySelectorAll("[data-tabs]").forEach((group) => {
    const buttons = group.querySelectorAll("[data-tab]");
    const panels = group.querySelectorAll("[data-tab-panel]");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-tab");
        buttons.forEach((b) => {
          const active = b === btn;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", String(active));
        });
        panels.forEach((p) => {
          p.classList.toggle("active", p.getAttribute("data-tab-panel") === key);
        });
      });
    });
  });

  // 4. Documentation live search
  const searchInput = document.querySelector("[data-doc-search]");
  const docSections = document.querySelectorAll(".doc-section");
  const navLinks = document.querySelectorAll(".docs-nav a");
  const emptyMsg = document.querySelector("[data-doc-empty]");

  if (searchInput && docSections.length > 0) {
    searchInput.addEventListener("input", () => {
      const q = searchInput.value.trim().toLowerCase();
      let visibleCount = 0;

      docSections.forEach((section) => {
        const haystack = (
          (section.getAttribute("data-keywords") || "") +
          " " +
          (section.textContent || "")
        ).toLowerCase();
        const match = !q || haystack.includes(q);
        section.classList.toggle("hidden-by-search", !match);
        if (match) visibleCount += 1;

        const id = section.getAttribute("id");
        navLinks.forEach((link) => {
          if (link.getAttribute("href") === `#${id}`) {
            link.parentElement.style.display = match ? "" : "none";
          }
        });
      });

      if (emptyMsg) {
        emptyMsg.style.display = visibleCount === 0 ? "block" : "none";
      }
    });
  }

  // 5. Active section indicator for docs sidebar
  if (docSections.length > 0 && navLinks.length > 0 && "IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const id = entry.target.getAttribute("id");
            navLinks.forEach((link) => {
              link.classList.toggle("active", link.getAttribute("href") === `#${id}`);
            });
          }
        });
      },
      { rootMargin: "-20% 0px -65% 0px" }
    );
    docSections.forEach((sec) => observer.observe(sec));
  }
})();
