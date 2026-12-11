const scanInput = document.getElementById("scanInput");
const scanButton = document.getElementById("scanButton");
const resultBox = document.getElementById("resultBox");
const recentList = document.getElementById("recentList");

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

async function loadRecentScans() {
  const { recentScans = [] } = await chrome.storage.session.get("recentScans");
  recentList.innerHTML = recentScans.length
    ? recentScans
        .slice(0, 4)
        .map((item) => {
          const verdictRaw = String(item?.verdict || "suspicious").toLowerCase();
          const verdict = ["clean", "suspicious", "malicious"].includes(verdictRaw) ? verdictRaw : "suspicious";
          return `
          <li class="recent-item">
            <span class="recent-label">${esc(item?.label || "Scanned message")}</span>
            <span class="badge ${verdict}">${esc(verdict)}</span>
          </li>`;
        })
        .join("")
    : `<li class="recent-item">No scans yet</li>`;
}

scanButton.addEventListener("click", () => {
  const text = scanInput.value.trim();
  if (!text) return;

  scanButton.disabled = true;
  scanButton.textContent = "Scanning...";
  resultBox.classList.add("hidden");

  chrome.runtime.sendMessage(
    { type: "SCAN_TEXT", payload: { text } },
    async (res) => {
      scanButton.disabled = false;
      scanButton.textContent = "Scan a message";
      resultBox.classList.remove("hidden");

      if (!res || !res.ok) {
        if (res?.needsAuth) {
          const loginHref = safeHttpUrl(res.loginUrl);
          resultBox.innerHTML = `
            <div class="badge suspicious">Sign in required</div>
            <div>${esc(res.error || "Sign in on CatPhish to scan messages.")}</div>
            <a class="auth-link" href="${esc(loginHref)}" target="_blank" rel="noopener noreferrer">Sign in to CatPhish &rarr;</a>
          `;
          return;
        }
        resultBox.innerHTML = `<div class="badge malicious">Error</div><div>${esc(res?.error || "Could not reach CatPhish API.")}</div>`;
        return;
      }

      const verdictRaw = String(res.data?.verdict || "suspicious").toLowerCase();
      const verdict = ["clean", "suspicious", "malicious"].includes(verdictRaw) ? verdictRaw : "suspicious";
      const summary = res.data?.summary || "";
      const reasons = Array.isArray(res.data?.reasons) ? res.data.reasons : [];
      const reasonItems = reasons.map((r) => `<li>${esc(r)}</li>`).join("");
      resultBox.innerHTML = `
        <div class="badge ${verdict}">${esc(verdict)}</div>
        <div>${esc(summary)}</div>
        ${reasonItems ? `<ul>${reasonItems}</ul>` : ""}
      `;
      await loadRecentScans();
    }
  );
});

loadRecentScans();
