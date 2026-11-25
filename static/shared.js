/* Shared chrome: announcement bar, navbar, theme toggle, session helpers. */

const CatPhish = {
  esc(s) {
    return (s ?? "").toString()
      .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  },

  /* The mark is the favicon itself (a plush cat eating a fish on a dark
     badge), loaded as an image rather than inlined. One file means the
     navbar, the browser tab and the phone mock-ups can never drift into
     three slightly different cats. alt is empty because the wordmark
     beside it already says "CatPhish" to a screen reader. */
  logo: `<img class="brand-mark" src="/static/favicon.svg?v=20261125" alt="" width="34" height="34">`,

  icon: {
    email: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px;margin-right:3px;"><rect x="2" y="4.5" width="20" height="15" rx="2"/><path d="M3 6.5 L12 13 L21 6.5"/></svg>`,
    sms: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px;margin-right:3px;"><path d="M3 4.5 H21 V16 H9 L4.5 20 V16 H3 Z"/></svg>`,
  },

  theme: {
    // Dark by default (the redesign is built dark-first). Anyone
    // who already picked light keeps it: the stored choice still wins.
    get() {
      let saved = null;
      try { saved = localStorage.getItem("reportit-theme"); } catch { saved = null; }
      return saved || "dark";
    },
    set(mode) {
      try { localStorage.setItem("reportit-theme", mode); } catch { /* private mode */ }
      document.documentElement.dataset.theme = mode;
      const btn = document.querySelector(".theme-toggle");
      if (btn) btn.textContent = mode === "dark" ? "☀" : "☾";
    },
    toggle() { this.set(this.get() === "dark" ? "light" : "dark"); },
  },

  async me() {
    try {
      const r = await fetch("/api/me");
      return (await r.json()).user;
    } catch { return null; }
  },

  async logout() {
    await fetch("/api/logout", { method: "POST" });
    location.href = "/";
  },

  dismissBanner() {
    localStorage.setItem("reportit-banner", "off");
    const el = document.querySelector(".announce");
    if (el) el.remove();
  },

  /* Renders the announcement bar + navbar into #topbar. `active` = current
     path. `opts.overlay` lays the bar transparently over whatever comes
     next (the landing page's illustration) instead of on its own strip. */
  async topbar(active, opts = {}) {
    const user = await this.me();
    const link = (href, label) =>
      `<a href="${href}" class="${active === href ? "active" : ""}">${label}</a>`;

    const banner = localStorage.getItem("reportit-banner") === "off" ? "" : `
      <div class="announce">
        New: every scan now follows each link's redirects hop by hop, then
        opens where it lands in a sandbox.
        <button class="dismiss" aria-label="Dismiss" onclick="CatPhish.dismissBanner()">✕</button>
      </div>`;

    let links, right;
    if (user) {
      links = `
        ${link("/dashboard", "Dashboard")}
        ${link("/scan", "Scanner")}
        ${link("/history", "Case History")}`;
      right = `
        <span class="welcome">Hi, <b>${this.esc(user.name)}</b></span>
        <button class="btn outline pill" onclick="CatPhish.logout()">Sign out</button>`;
    } else {
      // These must match real section ids in index.html -- there is no
      // section#why any more, and a nav link to a missing anchor just
      // silently does nothing.
      links = `
        ${link("/#how", "How it works")}
        ${link("/#checks", "Checks")}
        ${link("/#trust", "Privacy")}
        ${link("/#faq", "FAQ")}`;
      // The right side is a single quiet "Sign in"; the big
      // call to action lives in the hero and the floating pill instead.
      right = `<a href="/login" class="text-link">Sign in</a>`;
    }

    document.getElementById("topbar").innerHTML = `
      ${banner}
      <div class="navbar${opts.overlay ? " overlay" : ""}">
        <div class="nav-inner">
          <nav class="nav-links">${links}</nav>
          <a class="brand" href="/" aria-label="CatPhish home">
            ${this.logo}
            <!-- "Phish" carries the accent colour: the eye lands on the
                 security word, not the cat, which is what stops the name
                 reading as a dating-scam tool. -->
            <span class="brand-name">Cat<span class="tld">Phish</span></span>
          </a>
          <div class="nav-right">
            ${right}
            <button class="theme-toggle" title="Toggle theme"
                    onclick="CatPhish.theme.toggle()"></button>
          </div>
        </div>
      </div>`;
    this.theme.set(this.theme.get());
    return user;
  },
};

/* Apply saved theme as early as this script runs. Each page's <html> tag
   also says data-theme="dark", so the default paints correctly even
   before this line executes. */
document.documentElement.dataset.theme = CatPhish.theme.get();
