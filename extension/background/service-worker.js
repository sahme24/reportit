// CatPhish Manifest V3 Background Service Worker
// The app server itself, not catphish.web.app: that address only redirects
// here, and a redirect turns the scan's POST into a GET, which is a 405.
const DEFAULT_API_BASE = "https://catphish-22592.northcentralus.cloudapp.azure.com";
const CACHE_TTL_MS = 15 * 60 * 1000;

const BADGE_CONFIG = {
  clean: { text: "", color: "#10B981" },
  suspicious: { text: "?", color: "#F59E0B" },
  malicious: { text: "!", color: "#EF4444" },
};

async function getApiBase() {
  const { apiBase } = await chrome.storage.local.get("apiBase");
  const raw = typeof apiBase === "string" && apiBase.trim() ? apiBase.trim() : DEFAULT_API_BASE;
  return raw.replace(/\/+$/, "");
}

function normalizeVerdict(verdict) {
  const upper = String(verdict || "").toUpperCase();
  if (upper === "MALICIOUS") return "malicious";
  if (upper === "SUSPICIOUS") return "suspicious";
  return "clean";
}

function buildScanRequest(type, payload) {
  if (type === "SCAN_EMAIL") {
    const hasHeaders = Boolean(payload.sender || payload.replyTo || payload.subject);
    const lines = [];
    if (hasHeaders) {
      if (payload.sender) lines.push(`From: ${payload.sender}`);
      if (payload.replyTo) lines.push(`Reply-To: ${payload.replyTo}`);
      if (payload.subject) lines.push(`Subject: ${payload.subject}`);
      lines.push("");
    }
    const body = String(payload.bodySnippet || "").trim();
    if (body) lines.push(body);
    const links = Array.isArray(payload.links)
      ? payload.links.filter((u) => typeof u === "string" && /^https?:\/\//i.test(u) && !body.includes(u))
      : [];
    if (links.length) {
      if (body) lines.push("");
      lines.push(...links);
    }
    return {
      raw: lines.join("\n").trim() || "(empty message)",
      kind: hasHeaders ? "email" : "sms",
      offline: false,
    };
  }

  const rawText = String(payload.text || "").trim();
  const hasEmailHeaders = /^(From|To|Subject|Date|Return-Path|Authentication-Results|Received):/i.test(rawText);
  return {
    raw: rawText,
    kind: hasEmailHeaders ? "email" : "sms",
    offline: false,
  };
}

function defangUrl(url) {
  const s = String(url || "").trim();
  if (!s) return "";
  try {
    const parsed = new URL(s);
    const scheme = parsed.protocol === "https:" ? "hxxps://" : parsed.protocol === "http:" ? "hxxp://" : parsed.protocol + "//";
    const host = parsed.host.replaceAll(".", "[.]");
    return `${scheme}${host}${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return s.replace(/^https:\/\//i, "hxxps://").replace(/^http:\/\//i, "hxxp://");
  }
}

function normalizeCaseResponse(caseData, apiBase) {
  const verdict = normalizeVerdict(caseData?.verdict);
  const rawVerdict = String(caseData?.verdict || verdict.toUpperCase());
  const score = Number.isFinite(caseData?.score) ? caseData.score : 0;

  const aiSummary = caseData?.ai_opinion?.summary;
  const summary =
    typeof aiSummary === "string" && aiSummary.trim()
      ? aiSummary.trim()
      : `${rawVerdict} (score ${score}/100)`;

  const findings = Array.isArray(caseData?.findings) ? caseData.findings : [];
  const nonOk = findings.filter((f) => f && f.severity !== "ok");
  const picked = (nonOk.length ? nonOk : findings).slice(0, 5);
  const reasons = picked
    .map((f) => {
      const title = String(f.title || "").trim();
      const detail = String(f.detail || "").trim();
      if (title && detail && detail !== title) return `${title}: ${detail}`;
      return title || detail;
    })
    .filter(Boolean);

  const hops = [];
  const sandbox = Array.isArray(caseData?.sandbox) ? caseData.sandbox : [];
  for (const item of sandbox) {
    if (Array.isArray(item?.redirects) && item.redirects.length) {
      const formatted = item.redirects
        .map((r) => {
          if (typeof r === "string") return defangUrl(r);
          if (r && typeof r === "object") {
            const from = defangUrl(r.from || "");
            const to = defangUrl(r.to || "");
            const status = r.status ? ` [${r.status}]` : "";
            if (from && to) return `${from} ->${status} ${to}`;
            return to || from;
          }
          return "";
        })
        .filter(Boolean);
      if (formatted.length) hops.push(formatted.join(" | "));
    } else if (item?.landed_on) {
      hops.push(String(item.landed_on));
    }
  }
  if (!hops.length && Array.isArray(caseData?.urls)) {
    for (const u of caseData.urls.slice(0, 5)) {
      if (u?.defanged) hops.push(String(u.defanged));
      else if (u?.domain) hops.push(String(u.domain));
    }
  }

  const tier = caseData?.tier === "anonymous" ? "anonymous" : "signed_in";
  return {
    id: String(caseData?.case_id || Date.now()),
    tier,
    verdict,
    score,
    summary,
    reasons,
    hops,
    reportUrl: tier === "anonymous" ? `${apiBase}/scan` : `${apiBase}/history`,
  };
}

async function getCachedVerdict(cacheKey) {
  const result = await chrome.storage.session.get(cacheKey);
  const entry = result[cacheKey];
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
    await chrome.storage.session.remove(cacheKey);
    return null;
  }
  return entry.data;
}

async function setCachedVerdict(cacheKey, data) {
  await chrome.storage.session.set({
    [cacheKey]: { timestamp: Date.now(), data },
  });
}

async function saveRecentScan(scanSummary) {
  const { recentScans = [] } = await chrome.storage.session.get("recentScans");
  const updated = [scanSummary, ...recentScans.filter((s) => s.id !== scanSummary.id)].slice(0, 10);
  await chrome.storage.session.set({ recentScans: updated });
}

async function updateTabBadge(tabId, verdict) {
  if (!tabId) return;
  const cfg = BADGE_CONFIG[verdict] || { text: "", color: "#E07B24" };
  await chrome.action.setBadgeText({ tabId, text: cfg.text });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
}

async function callCatPhishScanApi(type, payload, apiBase) {
  const scanReq = buildScanRequest(type, payload);
  const response = await fetch(`${apiBase}/api/scan`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(scanReq),
  });

  if (!response.ok) {
    let errBody = null;
    let detail = `CatPhish API error (${response.status})`;
    try {
      errBody = await response.json();
      if (typeof errBody?.detail === "string") detail = errBody.detail;
      else if (typeof errBody?.detail?.message === "string") detail = errBody.detail.message;
    } catch {
      /* ignore non-JSON error bodies */
    }
    if (response.status === 401 || (response.status === 429 && errBody?.detail?.needs_auth)) {
      const err = new Error(
        response.status === 401 ? "Sign in to CatPhish to scan" : detail
      );
      err.needsAuth = true;
      err.loginUrl = `${apiBase}/login?next=/scan`;
      throw err;
    }
    throw new Error(detail);
  }

  const caseData = await response.json();
  return normalizeCaseResponse(caseData, apiBase);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "SCAN_EMAIL" || message?.type === "SCAN_TEXT") {
    (async () => {
      try {
        const apiBase = await getApiBase();
        const cacheKey = message.cacheKey ? `scan:${apiBase}:${message.cacheKey}` : null;
        let data = cacheKey ? await getCachedVerdict(cacheKey) : null;

        if (!data) {
          data = await callCatPhishScanApi(message.type, message.payload || {}, apiBase);
          if (cacheKey && data.tier !== "anonymous") {
            await setCachedVerdict(cacheKey, data);
          }
        }

        await saveRecentScan({
          id: data.id || String(Date.now()),
          label: message.payload?.subject || message.payload?.text?.slice(0, 48) || "Scanned message",
          verdict: data.verdict,
          reportUrl: data.reportUrl || `${apiBase}/scan`,
          scannedAt: Date.now(),
        });

        if (sender.tab?.id) {
          await updateTabBadge(sender.tab.id, data.verdict);
        }

        sendResponse({ ok: true, data });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err.message || "Scan failed",
          needsAuth: Boolean(err.needsAuth),
          loginUrl: err.loginUrl || `${DEFAULT_API_BASE}/login`,
        });
      }
    })();

    return true;
  }
});
