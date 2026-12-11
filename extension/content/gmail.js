// CatPhish Gmail Content Script (Shadow DOM isolated)
(() => {
  const ROOT_ID = "catphish-inline-root";
  const LYNX_ICON_SVG = `
    <svg width="18" height="18" viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <g stroke="#E07B24" stroke-width="4.4" stroke-linecap="round" stroke-linejoin="round">
        <path d="M11.6 11.4 Q14.4 11.4 16.6 12.6 C20.4 15.2 22.8 18.8 25.0 21.8 Q32 23.2 39.0 21.8 C41.2 18.8 43.6 15.2 47.4 12.6 Q49.6 11.4 52.4 11.4"/>
        <path d="M17.8 7.8 Q17.0 10.2 16.6 12.6 C15.2 18.2 15.4 23.8 17.4 28.4 C21.2 29.4 24.8 30.8 26.2 33.4 C26.6 35.8 26.6 39.2 26.6 42.4"/>
        <path d="M46.2 7.8 Q47.0 10.2 47.4 12.6 C48.8 18.2 48.6 23.8 46.6 28.4 C42.8 29.4 39.2 30.8 37.8 33.4 C37.4 35.8 37.4 39.2 37.4 42.4"/>
        <path d="M17.4 28.4 C14.6 32.0 12.6 35.6 12.8 39.4 C13.0 42.8 16.2 44.6 19.2 46.4 C21.6 47.8 23.6 50.6 26.6 50.2 C28.8 49.9 30.5 48.4 32.0 46.8 C34.2 44.6 36.2 43.4 37.4 42.4"/>
        <path d="M46.6 28.4 C49.4 32.0 51.4 35.6 51.2 39.4 C51.0 42.8 47.8 44.6 44.8 46.4 C42.4 47.8 40.4 50.6 37.4 50.2 C35.2 49.9 33.5 48.4 32.0 46.8 C29.8 44.6 27.8 43.4 26.6 42.4"/>
        <path d="M26.6 42.2 Q32 40.8 37.4 42.2"/>
        <path d="M25.0 50.4 C26.8 54.8 29.2 56.2 32.0 56.2 C34.8 56.2 37.2 54.8 39.0 50.4"/>
      </g>
    </svg>`;

  let lastMessageId = null;

  function esc(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function safeHttpUrl(url) {
    try {
      const parsed = new URL(String(url || ""));
      return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : "#";
    } catch {
      return "#";
    }
  }

  function extractEmailContext(container) {
    const subjectEl = document.querySelector("h2.hP");
    const senderEl = container.querySelector("span.gD");
    const replyToEl = container.querySelector('[data-reply-to], span[email].g2');
    const bodyEl = container.querySelector(".a3s");

    const links = Array.from(bodyEl ? bodyEl.querySelectorAll("a[href]") : [])
      .map((a) => a.href)
      .filter((href) => /^https?:\/\//i.test(href));

    const senderEmail = senderEl?.getAttribute("email") || "";
    const senderName = senderEl?.getAttribute("name") || senderEl?.textContent?.trim() || "";
    const sender = senderEmail
      ? (senderName && senderName !== senderEmail ? `${senderName} <${senderEmail}>` : senderEmail)
      : senderName;

    return {
      messageId: container.getAttribute("data-message-id") || "",
      sender,
      replyTo: replyToEl?.getAttribute("email") || "",
      subject: subjectEl?.textContent?.trim() || "",
      links: Array.from(new Set(links)).slice(0, 25),
      bodySnippet: (bodyEl?.innerText || "").slice(0, 2000),
    };
  }

  function renderWidget(mountTarget, emailCtx) {
    const existing = document.getElementById(ROOT_ID);
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = ROOT_ID;
    host.style.margin = "8px 0";
    const shadow = host.attachShadow({ mode: "open" });

    shadow.innerHTML = `
      <style>
        :host { all: initial; font-family: Inter, -apple-system, BlinkMacSystemFont, sans-serif; }
        .wrap { display: inline-flex; flex-direction: column; gap: 8px; }
        .pill {
          display: inline-flex; align-items: center; gap: 8px;
          background: #110D0A; color: #FFFFFF; border: 1px solid #E07B24;
          border-radius: 9999px; padding: 6px 12px; font-size: 12px; font-weight: 500;
          cursor: pointer; transition: background 0.15s ease;
        }
        .pill:hover { background: #261C16; }
        .dot { width: 8px; height: 8px; border-radius: 50%; background: #F5A642; flex-shrink: 0; }
        .dot.scanning { animation: pulse 1.1s ease-in-out infinite; }
        .dot.clean { background: #10B981; }
        .dot.suspicious { background: #F59E0B; }
        .dot.malicious { background: #EF4444; }
        @keyframes pulse { 50% { opacity: 0.4; } }
        .drawer {
          display: none; max-width: 420px; background: #110D0A; color: #FFFFFF;
          border: 1px solid #261C16; border-radius: 12px; padding: 12px 14px;
          box-shadow: 0 12px 28px rgba(0, 0, 0, 0.45); font-size: 12px; line-height: 1.5;
        }
        .drawer.open { display: block; }
        .title { font-weight: 600; margin-bottom: 6px; color: #F4E4C1; }
        ul { margin: 6px 0 8px 16px; padding: 0; color: #B8A99A; }
        .hops {
          margin: 6px 0 8px; padding: 6px 8px; border-radius: 8px; background: #0A0806;
          color: #B8A99A; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 11px;
          overflow-wrap: anywhere;
        }
        .link { color: #F5A642; text-decoration: none; font-weight: 500; }
        .link:hover { text-decoration: underline; }
      </style>
      <div class="wrap">
        <button class="pill" id="scanBtn" type="button">
          ${LYNX_ICON_SVG}
          <span class="dot" id="statusDot"></span>
          <span id="statusLabel">Scan with CatPhish</span>
        </button>
        <div class="drawer" id="drawer"></div>
      </div>
    `;

    const scanBtn = shadow.getElementById("scanBtn");
    const statusDot = shadow.getElementById("statusDot");
    const statusLabel = shadow.getElementById("statusLabel");
    const drawer = shadow.getElementById("drawer");
    let scanned = false;
    let scanning = false;

    scanBtn.addEventListener("click", () => {
      if (scanning) return;
      if (scanned) {
        drawer.classList.toggle("open");
        return;
      }

      scanning = true;
      statusDot.className = "dot scanning";
      statusLabel.textContent = "Checking redirects...";
      chrome.runtime.sendMessage(
        {
          type: "SCAN_EMAIL",
          cacheKey: emailCtx.messageId || null,
          payload: {
            sender: emailCtx.sender,
            replyTo: emailCtx.replyTo,
            subject: emailCtx.subject,
            links: emailCtx.links,
            bodySnippet: emailCtx.bodySnippet,
          },
        },
        (res) => {
          scanning = false;
          if (!res || !res.ok) {
            statusDot.className = "dot";
            if (res?.needsAuth) {
              statusLabel.textContent = "Sign in to CatPhish";
              const loginHref = safeHttpUrl(res.loginUrl);
              drawer.innerHTML = `
                <div class="title">Sign in required</div>
                <div style="color:#B8A99A;margin-bottom:8px;">${esc(res.error || "Sign in once on CatPhish, then click to scan this message.")}</div>
                <a class="link" href="${esc(loginHref)}" target="_blank" rel="noopener noreferrer">Sign in to CatPhish &rarr;</a>
              `;
              drawer.classList.add("open");
              return;
            }
            statusLabel.textContent = "Scan failed — retry";
            return;
          }

          scanned = true;
          const verdictRaw = String(res.data?.verdict || "suspicious").toLowerCase();
          const verdict = ["clean", "suspicious", "malicious"].includes(verdictRaw) ? verdictRaw : "suspicious";
          const summary = res.data?.summary || "Verdict ready";
          const reasons = Array.isArray(res.data?.reasons) ? res.data.reasons : [];
          const hops = Array.isArray(res.data?.hops) ? res.data.hops : [];
          const reportUrl = safeHttpUrl(res.data?.reportUrl);

          statusDot.className = `dot ${verdict}`;
          statusLabel.textContent = `CatPhish: ${verdict.toUpperCase()}`;

          const reasonsHtml = reasons.length
            ? `<ul>${reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>`
            : "";
          const hopsHtml = hops.length
            ? `<div class="hops">${hops.map((h) => esc(h)).join("<br>")}</div>`
            : "";

          drawer.innerHTML = `
            <div class="title">${esc(summary)}</div>
            ${reasonsHtml}
            ${hopsHtml}
            <a class="link" href="${esc(reportUrl)}" target="_blank" rel="noopener noreferrer">Open full report in CatPhish &rarr;</a>
          `;
          drawer.classList.add("open");
        }
      );
    });

    mountTarget.parentElement?.insertBefore(host, mountTarget.nextSibling);
  }

  function scanDomForOpenMessage() {
    const containers = Array.from(document.querySelectorAll("[data-message-id]"));
    if (!containers.length) return;
    const expanded = containers.filter((el) => el.querySelector(".a3s"));
    const msgContainer = expanded.length ? expanded[expanded.length - 1] : containers[containers.length - 1];
    const msgId = msgContainer.getAttribute("data-message-id");
    if (msgId && msgId === lastMessageId && document.getElementById(ROOT_ID)) return;

    const headerTarget = msgContainer.querySelector(".gE") || msgContainer.querySelector("h2.hP");
    if (!headerTarget) return;

    lastMessageId = msgId;
    const ctx = extractEmailContext(msgContainer);
    renderWidget(headerTarget, ctx);
  }

  const observer = new MutationObserver(() => scanDomForOpenMessage());
  observer.observe(document.body, { childList: true, subtree: true });
  scanDomForOpenMessage();
})();
