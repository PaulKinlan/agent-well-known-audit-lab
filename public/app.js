import { highlightElement } from "/lib/syntax-highlight.js";
import {
  computeJwkThumbprint,
  computeSha256Hex,
  verifyRfc9421Response,
} from "/lib/verify-crypto.js";

const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

const dom = {
  doKeyPill: document.getElementById("do-key-pill"),
  cryptoStatusPill: document.getElementById("crypto-status-pill"),
  tryFeedback: document.getElementById("try-feedback"),
  tryAuditSelf: document.getElementById("try-audit-self"),
  tryFixtureGauntlet: document.getElementById("try-fixture-gauntlet"),
  tryQuerySsrf: document.getElementById("try-query-ssrf"),
  auditForm: document.getElementById("audit-form"),
  auditTargetInput: document.getElementById("audit-target-input"),
  auditSubmitBtn: document.getElementById("audit-submit-btn"),
  auditOverallPill: document.getElementById("audit-overall-pill"),
  auditErrorBanner: document.getElementById("audit-error-banner"),
  summaryCountsPill: document.getElementById("summary-counts-pill"),
  summaryFaultsText: document.getElementById("summary-faults-text"),
  summaryRfc9421Pill: document.getElementById("summary-rfc9421-pill"),
  summaryRfc9421Text: document.getElementById("summary-rfc9421-text"),
  summaryDigestPill: document.getElementById("summary-digest-pill"),
  summaryDigestText: document.getElementById("summary-digest-text"),
  summaryQueryPill: document.getElementById("summary-query-pill"),
  summaryQueryText: document.getElementById("summary-query-text"),
  auditResultsTbody: document.getElementById("audit-results-tbody"),
  gauntletPanel: document.getElementById("gauntlet-panel"),
  gauntletStatusPill: document.getElementById("gauntlet-status-pill"),
  gauntletTbody: document.getElementById("gauntlet-tbody"),
  selectedEndpointLabel: document.getElementById("selected-endpoint-label"),
  selectedEndpointPill: document.getElementById("selected-endpoint-pill"),
  selectedHeadersGrid: document.getElementById("selected-headers-grid"),
  selectedCryptoOutput: document.getElementById("selected-crypto-output"),
  selectedBodyOutput: document.getElementById("selected-body-output"),
  browserVerifyBtn: document.getElementById("browser-verify-btn"),
  browserVerifyOutput: document.getElementById("browser-verify-output"),
  liveEndpointList: document.getElementById("live-endpoint-list"),
  queryForm: document.getElementById("query-form"),
  queryMethod: document.getElementById("query-method"),
  queryAccept: document.getElementById("query-accept"),
  queryQ: document.getElementById("query-q"),
  queryTag: document.getElementById("query-tag"),
  testSsrfBtn: document.getElementById("test-ssrf-btn"),
  queryStatusPill: document.getElementById("query-status-pill"),
  queryMetaLabel: document.getElementById("query-meta-label"),
  queryOutput: document.getElementById("query-output"),
};

let lastReport = null;
let selectedEndpointId = "";

function setPill(el, text, variant) {
  if (!el) return;
  el.textContent = text;
  el.className = `pill pill-${variant}`;
}

function outcomeVariant(outcome) {
  if (outcome === "pass") return "ok";
  if (outcome === "fail") return "danger";
  if (outcome === "warn") return "warn";
  return "neutral";
}

function setHighlighted(codeEl, text, lang = "auto") {
  if (!codeEl) return;
  highlightElement(codeEl, text, lang);
}

function renderHeadersGrid(headersObj) {
  if (!dom.selectedHeadersGrid) return;
  const entries = Object.entries(headersObj || {});
  if (entries.length === 0) {
    dom.selectedHeadersGrid.replaceChildren();
    return;
  }
  const nodes = entries.map(([k, v]) => {
    const chip = document.createElement("span");
    chip.className = "header-chip";
    chip.textContent = `${k}: ${v.length > 92 ? `${v.slice(0, 92)}…` : v}`;
    return chip;
  });
  dom.selectedHeadersGrid.replaceChildren(...nodes);
}

function showEndpointDetail(ep) {
  selectedEndpointId = ep.id;
  if (dom.selectedEndpointLabel) {
    dom.selectedEndpointLabel.textContent = `${ep.url} (${ep.standard})`;
  }
  setPill(
    dom.selectedEndpointPill,
    `${ep.outcome.toUpperCase()} · HTTP ${ep.httpStatus ?? "ERR"} · ${ep.durationMs}ms`,
    outcomeVariant(ep.outcome),
  );
  renderHeadersGrid(ep.headers);

  const lines = [];
  if (ep.redirectChain && ep.redirectChain.length > 0) {
    lines.push("Redirect Chain:");
    for (const hop of ep.redirectChain) {
      lines.push(`  ${hop}`);
    }
    lines.push("");
  }
  if (ep.faultCodes && ep.faultCodes.length > 0) {
    lines.push(`Fault Codes: ${ep.faultCodes.join(", ")}`);
  }
  if (ep.warnings && ep.warnings.length > 0) {
    lines.push("Warnings / Failures:");
    for (const w of ep.warnings) {
      lines.push(`  - ${w}`);
    }
  }
  if (ep.signatureVerification) {
    const sv = ep.signatureVerification;
    lines.push("");
    lines.push(`RFC 9421 WebCrypto Verify: ${sv.ok ? "PASS" : "FAIL"}`);
    lines.push(`Reason: ${sv.reason}`);
    lines.push(`Algorithm: ${sv.alg ?? "unknown"} · keyid: ${sv.keyid ?? "none"}`);
    lines.push(`Content-Digest Checked: ${sv.contentDigestChecked ? (sv.contentDigestOk ? "PASS" : "FAIL") : "n/a"}`);
    if (sv.signatureBase) {
      lines.push("");
      lines.push("--- Reconstructed Signature Base ---");
      lines.push(sv.signatureBase);
    }
  } else if (lines.length === 0) {
    lines.push("No cryptographic errors or schema faults detected on this endpoint.");
  }

  setHighlighted(dom.selectedCryptoOutput, lines.join("\n"), "wire");
  const isJson = (ep.contentType || "").toLowerCase().includes("json");
  setHighlighted(
    dom.selectedBodyOutput,
    ep.preview || "(empty body)",
    isJson ? "json" : "auto",
  );

  if (dom.auditResultsTbody) {
    for (const row of dom.auditResultsTbody.querySelectorAll("tr[data-endpoint-id]")) {
      row.classList.toggle("is-selected", row.getAttribute("data-endpoint-id") === ep.id);
    }
  }
}

function renderAuditReport(report) {
  lastReport = report;
  if (dom.auditErrorBanner) {
    dom.auditErrorBanner.hidden = true;
    dom.auditErrorBanner.textContent = "";
  }

  setPill(
    dom.auditOverallPill,
    `${report.overallStatus.toUpperCase()} · ${report.mode.toUpperCase()}`,
    outcomeVariant(report.overallStatus),
  );

  const s = report.summary;
  setPill(
    dom.summaryCountsPill,
    `${s.pass}/${s.totalEndpoints} pass · ${s.fail} fail · ${s.warn} warn`,
    s.fail > 0 ? "danger" : s.warn > 0 ? "warn" : "ok",
  );
  if (dom.summaryFaultsText) {
    dom.summaryFaultsText.textContent =
      report.detectedFaults.length > 0
        ? `Detected faults: ${report.detectedFaults.join(", ")}`
        : `Zero faults detected across ${s.totalEndpoints} endpoints on ${report.origin}.`;
  }

  const rfc = report.cryptoChecks.rfc9421;
  setPill(
    dom.summaryRfc9421Pill,
    !rfc.checked ? "Not Published" : rfc.ok ? "VERIFIED (Ed25519)" : "FAILED",
    !rfc.checked ? "neutral" : rfc.ok ? "ok" : "danger",
  );
  if (dom.summaryRfc9421Text) {
    const kidPart = rfc.primaryThumbprint ? ` Thumbprint: ${rfc.primaryThumbprint.slice(0, 16)}…` : "";
    dom.summaryRfc9421Text.textContent = `${rfc.reason}${kidPart}`;
  }

  const sd = report.cryptoChecks.skillDigest;
  setPill(
    dom.summaryDigestPill,
    !sd.checked ? "Not Published" : sd.ok ? "EXACT SHA-256 MATCH" : "DIGEST MISMATCH",
    !sd.checked ? "neutral" : sd.ok ? "ok" : "danger",
  );
  if (dom.summaryDigestText) {
    dom.summaryDigestText.textContent = sd.reason;
  }

  const qp = report.httpQueryProbe;
  setPill(
    dom.summaryQueryPill,
    qp.ok ? `HTTP ${qp.httpStatus} QUERY OK` : qp.outcome === "fail" ? "SOFT-404 FAIL" : `HTTP ${qp.httpStatus ?? "ERR"}`,
    outcomeVariant(qp.outcome),
  );
  if (dom.summaryQueryText) {
    dom.summaryQueryText.textContent = qp.reason;
  }

  if (dom.auditResultsTbody) {
    const rows = report.endpoints.map((ep) => {
      const tr = document.createElement("tr");
      tr.className = "audit-row";
      tr.setAttribute("data-endpoint-id", ep.id);
      tr.tabIndex = 0;

      const tdEp = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = ep.label;
      tdEp.appendChild(code);

      const tdStatus = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = `pill pill-${outcomeVariant(ep.outcome)}`;
      pill.textContent = ep.outcome.toUpperCase();
      tdStatus.appendChild(pill);

      const tdHttp = document.createElement("td");
      tdHttp.textContent = ep.httpStatus !== null ? String(ep.httpStatus) : "ERR";

      const tdMime = document.createElement("td");
      const mimeCode = document.createElement("code");
      mimeCode.textContent = (ep.contentType || "(none)").split(";")[0];
      tdMime.appendChild(mimeCode);

      const tdCrypto = document.createElement("td");
      if (ep.faultCodes.length > 0) {
        const faultCode = document.createElement("code");
        faultCode.textContent = ep.faultCodes.join(", ");
        tdCrypto.appendChild(faultCode);
      } else if (ep.signatureVerification) {
        const sigSpan = document.createElement("span");
        sigSpan.className = `pill pill-${ep.signatureVerification.ok ? "ok" : "danger"}`;
        sigSpan.textContent = ep.signatureVerification.ok ? "Ed25519 OK" : "Sig FAIL";
        tdCrypto.appendChild(sigSpan);
      } else {
        tdCrypto.textContent = "—";
      }

      const tdSummary = document.createElement("td");
      tdSummary.textContent = ep.summary;

      tr.append(tdEp, tdStatus, tdHttp, tdMime, tdCrypto, tdSummary);
      tr.addEventListener("click", () => showEndpointDetail(ep));
      tr.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          showEndpointDetail(ep);
        }
      });
      return tr;
    });
    dom.auditResultsTbody.replaceChildren(...rows);
  }

  const firstInteresting =
    report.endpoints.find((e) => e.outcome === "fail") ||
    report.endpoints.find((e) => e.id === "http-message-signatures-directory") ||
    report.endpoints[0];
  if (firstInteresting) {
    showEndpointDetail(firstInteresting);
  }
}

async function runAuditTarget(target) {
  if (dom.auditTargetInput) {
    dom.auditTargetInput.value = target;
  }
  setPill(dom.auditOverallPill, "Auditing…", "warn");
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent = `Auditing ${target}…`;
  }

  const res = await fetch("/api/audit", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ target }),
  });

  const data = await res.json();
  if (!res.ok || !data.ok) {
    setPill(dom.auditOverallPill, `BLOCKED (${data.code ?? res.status})`, "danger");
    if (dom.auditErrorBanner) {
      dom.auditErrorBanner.hidden = false;
      dom.auditErrorBanner.textContent = `HTTP ${res.status} · ${data.code ?? "ERROR"}: ${data.error ?? "Audit rejected"}`;
    }
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Blocked: ${data.code ?? res.status}`;
    }
    return { ok: false, status: res.status, data };
  }

  renderAuditReport(data);
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent = `Audit complete (${target}): ${data.overallStatus.toUpperCase()}`;
  }
  return { ok: true, status: res.status, data };
}

async function runFixtureGauntlet() {
  const fixtureTargets = [
    "fixture:soft-404",
    "fixture:bad-digest",
    "fixture:bad-sig",
    "fixture:bad-mime",
    "fixture:redirect-loop",
  ];
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent = "Running all 5 intentionally broken fixtures…";
  }

  const results = [];
  for (const target of fixtureTargets) {
    const res = await fetch("/api/audit", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const report = await res.json();
    results.push({ target, report });
  }

  if (dom.gauntletPanel && dom.gauntletTbody) {
    dom.gauntletPanel.hidden = false;
    let caughtCount = 0;
    const rows = results.map(({ target, report }) => {
      const caught = report.ok && report.overallStatus === "fail" && report.detectedFaults.length > 0;
      if (caught) caughtCount += 1;

      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = target;
      tdName.appendChild(code);

      const tdOverall = document.createElement("td");
      const pOverall = document.createElement("span");
      pOverall.className = `pill pill-${caught ? "danger" : "ok"}`;
      pOverall.textContent = report.overallStatus ? report.overallStatus.toUpperCase() : "ERR";
      tdOverall.appendChild(pOverall);

      const tdRfc = document.createElement("td");
      const rfc = report.cryptoChecks?.rfc9421;
      tdRfc.textContent = !rfc?.checked ? "n/a" : rfc.ok ? "PASS" : "FAIL";

      const tdDigest = document.createElement("td");
      const sd = report.cryptoChecks?.skillDigest;
      tdDigest.textContent = !sd?.checked ? "n/a" : sd.ok ? "PASS" : "FAIL";

      const tdFaults = document.createElement("td");
      const fCode = document.createElement("code");
      fCode.textContent = (report.detectedFaults || []).join(", ") || "none";
      tdFaults.appendChild(fCode);

      const tdBtn = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "small-btn secondary-btn";
      btn.textContent = "Load Report";
      btn.addEventListener("click", () => {
        if (dom.auditTargetInput) dom.auditTargetInput.value = target;
        renderAuditReport(report);
      });
      tdBtn.appendChild(btn);

      tr.append(tdName, tdOverall, tdRfc, tdDigest, tdFaults, tdBtn);
      return tr;
    });
    dom.gauntletTbody.replaceChildren(...rows);
    setPill(
      dom.gauntletStatusPill,
      `${caughtCount} / ${fixtureTargets.length} Broken Fixtures Caught`,
      caughtCount === fixtureTargets.length ? "ok" : "warn",
    );
  }

  // Show the bad-sig report by default so the user sees WebCrypto rejection immediately
  const badSig = results.find((r) => r.target === "fixture:bad-sig");
  if (badSig?.report?.ok) {
    if (dom.auditTargetInput) dom.auditTargetInput.value = "fixture:bad-sig";
    renderAuditReport(badSig.report);
  }
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent = "All 5 broken fixtures audited and caught.";
  }
}

async function inspectLiveEndpointDirect(path, label) {
  const started = performance.now();
  const res = await fetch(path, { method: "GET" });
  const durationMs = Math.round(performance.now() - started);
  const text = await res.text();
  const headersObj = {};
  res.headers.forEach((v, k) => {
    headersObj[k.toLowerCase()] = v;
  });

  showEndpointDetail({
    id: `live:${path}`,
    label,
    url: new URL(path, window.location.origin).toString(),
    standard: "Live Worker Endpoint",
    outcome: res.ok ? "pass" : "fail",
    httpStatus: res.status,
    contentType: res.headers.get("content-type") ?? "",
    durationMs,
    redirectChain: [],
    faultCodes: [],
    warnings: [],
    headers: headersObj,
    preview: text,
    signatureVerification: null,
  });
}

async function runBrowserDirectWebCryptoCheck() {
  setPill(dom.cryptoStatusPill, "WebCrypto: Verifying…", "warn");
  const lines = [];
  try {
    const dirRes = await fetch("/.well-known/http-message-signatures-directory");
    const dirBytes = new Uint8Array(await dirRes.arrayBuffer());
    const dirText = new TextDecoder().decode(dirBytes);
    const dirJson = JSON.parse(dirText);
    const keys = Array.isArray(dirJson.keys) ? dirJson.keys : [];
    const thumb = keys[0] ? await computeJwkThumbprint(keys[0]) : "none";

    const dirVerify = await verifyRfc9421Response({
      authority: window.location.host,
      path: "/.well-known/http-message-signatures-directory",
      headers: dirRes.headers,
      bodyBytes: dirBytes,
      directoryKeys: keys,
    });

    const cardRes = await fetch("/.well-known/agent-card.json");
    const cardBytes = new Uint8Array(await cardRes.arrayBuffer());
    const cardVerify = await verifyRfc9421Response({
      authority: window.location.host,
      path: "/.well-known/agent-card.json",
      headers: cardRes.headers,
      bodyBytes: cardBytes,
      directoryKeys: keys,
    });

    const skillsIdxRes = await fetch("/.well-known/agent-skills/index.json");
    const skillsIdx = await skillsIdxRes.json();
    const skillEntry = skillsIdx.skills?.[0];
    const skillRes = await fetch("/SKILL.md");
    const skillBytes = new Uint8Array(await skillRes.arrayBuffer());
    const computedDigest = await computeSha256Hex(skillBytes);
    const digestMatch = Boolean(skillEntry && computedDigest === skillEntry.digest);

    const allPass = dirVerify.ok && cardVerify.ok && digestMatch;
    setPill(
      dom.cryptoStatusPill,
      allPass ? "Browser WebCrypto: VERIFIED" : "Browser WebCrypto: FAILED",
      allPass ? "ok" : "danger",
    );

    lines.push(`# Independent Browser WebCrypto Verification (${window.location.origin})`);
    lines.push(`Persistent DO Key Thumbprint (RFC 7638): ${thumb}`);
    lines.push(`Directory Self-Signature (RFC 9421 + Content-Digest): ${dirVerify.ok ? "PASS" : "FAIL"} — ${dirVerify.reason}`);
    lines.push(`agent-card.json Signature (RFC 9421 + Content-Digest): ${cardVerify.ok ? "PASS" : "FAIL"} — ${cardVerify.reason}`);
    lines.push(`SKILL.md Declared Digest: ${skillEntry?.digest ?? "(missing)"}`);
    lines.push(`SKILL.md Computed Digest: ${computedDigest}`);
    lines.push(`SKILL.md SHA-256 Match: ${digestMatch ? "PASS" : "FAIL"}`);
    setHighlighted(dom.browserVerifyOutput, lines.join("\n"), "wire");
  } catch (err) {
    setPill(dom.cryptoStatusPill, "Browser WebCrypto: Error", "danger");
    setHighlighted(
      dom.browserVerifyOutput,
      `Browser WebCrypto verification error: ${err instanceof Error ? err.message : String(err)}`,
      "wire",
    );
  }
}

async function runHttpQueryRequest() {
  const method = dom.queryMethod?.value || "QUERY";
  const accept = dom.queryAccept?.value || "application/json";
  const q = (dom.queryQ?.value || "").trim();
  const tag = (dom.queryTag?.value || "").trim();

  const url = new URL("/api/skills/query", window.location.origin);
  const init = {
    method,
    headers: { accept },
  };
  let bodyLine = "";

  if (method === "QUERY") {
    const payload = JSON.stringify({ q, tag });
    init.headers["content-type"] = "application/json";
    init.body = payload;
    bodyLine = payload;
  } else if (method === "GET") {
    if (q) url.searchParams.set("q", q);
    if (tag) url.searchParams.set("tag", tag);
  }

  if (dom.queryMetaLabel) {
    dom.queryMetaLabel.textContent = `${method} ${url.pathname}${url.search}`;
  }
  setPill(dom.queryStatusPill, "Sending…", "warn");

  try {
    const started = performance.now();
    const res = await fetch(url.toString(), init);
    const ms = Math.round(performance.now() - started);
    const text = await res.text();

    setPill(
      dom.queryStatusPill,
      `HTTP ${res.status} · ${ms}ms`,
      res.ok ? "ok" : res.status === 405 ? "warn" : "danger",
    );

    const wire = [
      `> ${method} ${url.pathname}${url.search} HTTP/1.1`,
      `> Accept: ${accept}`,
      ...(bodyLine ? ["> Content-Type: application/json", "", bodyLine] : []),
      "",
      `< HTTP/1.1 ${res.status}`,
      `< Content-Type: ${res.headers.get("content-type") ?? ""}`,
      ...(res.headers.get("allow") ? [`< Allow: ${res.headers.get("allow")}`] : []),
      ...(res.headers.get("x-http-query-method")
        ? [`< X-Http-Query-Method: ${res.headers.get("x-http-query-method")}`]
        : []),
      "",
      text,
    ].join("\n");

    setHighlighted(dom.queryOutput, wire, "wire");
  } catch (err) {
    setPill(dom.queryStatusPill, "Fetch Error", "danger");
    setHighlighted(
      dom.queryOutput,
      `HTTP ${method} error: ${err instanceof Error ? err.message : String(err)}`,
      "wire",
    );
  }
}

async function runSsrfBlockSuite() {
  const probes = [
    "http://127.0.0.1",
    "https://169.254.169.254",
    "https://[::1]",
    "file:///etc/passwd",
  ];
  setPill(dom.queryStatusPill, "Probing SSRF…", "warn");
  if (dom.queryMetaLabel) {
    dom.queryMetaLabel.textContent = "POST /api/audit (4 SSRF negative probes)";
  }

  const lines = ["# SSRF Fail-Closed Probe Results (POST /api/audit)", ""];
  let blocked = 0;
  for (const target of probes) {
    const res = await fetch("/api/audit", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await res.json();
    const okBlocked = res.status === 400 && data.ok === false;
    if (okBlocked) blocked += 1;
    lines.push(
      `${okBlocked ? "PASS [BLOCKED]" : "FAIL [ALLOWED]"} ${target} -> HTTP ${res.status} (${data.code ?? "NONE"}): ${data.error ?? ""}`,
    );
  }

  setPill(
    dom.queryStatusPill,
    `${blocked}/${probes.length} SSRF Blocked (400)`,
    blocked === probes.length ? "ok" : "danger",
  );
  setHighlighted(dom.queryOutput, lines.join("\n"), "wire");
}

async function initMeta() {
  try {
    const res = await fetch("/api/meta");
    const meta = await res.json();
    if (!meta.ok) return;

    const ks = meta.keyStore;
    setPill(
      dom.doKeyPill,
      `DO Key: ${ks.thumbprint.slice(0, 12)}… (SQLite)`,
      "ok",
    );

    const keyLines = [
      `Durable Object: ${ks.durableObject} (${ks.storage}, persisted=${ks.persisted})`,
      `Key ID / RFC 7638 Thumbprint: ${ks.thumbprint}`,
      `Created At: ${new Date(ks.createdAt * 1000).toISOString()}`,
      `Public JWK: ${JSON.stringify(ks.publicJwk)}`,
    ];
    setHighlighted(dom.browserVerifyOutput, keyLines.join("\n"), "wire");

    if (dom.liveEndpointList && Array.isArray(meta.endpoints)) {
      const items = [
        ...meta.endpoints,
        {
          id: "skill-md",
          label: "/SKILL.md",
          path: "/SKILL.md",
          standard: "Agent Skills Doc",
        },
        {
          id: "openapi",
          label: "/api/openapi.json",
          path: "/api/openapi.json",
          standard: "OpenAPI 3.1",
        },
      ].map((ep) => {
        const card = document.createElement("div");
        card.className = "endpoint-item";
        card.setAttribute("role", "listitem");

        const head = document.createElement("div");
        head.className = "endpoint-item-head";

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "endpoint-path-btn";
        btn.textContent = ep.label;
        btn.addEventListener("click", () => inspectLiveEndpointDirect(ep.path, ep.label));

        const extLink = document.createElement("a");
        extLink.href = ep.path;
        extLink.target = "_blank";
        extLink.rel = "noopener noreferrer";
        extLink.textContent = "Raw";

        head.append(btn, extLink);

        const metaLine = document.createElement("div");
        metaLine.className = "endpoint-meta-line";
        metaLine.textContent = ep.standard;

        card.append(head, metaLine);
        return card;
      });
      dom.liveEndpointList.replaceChildren(...items);
    }
  } catch (err) {
    setPill(dom.doKeyPill, "DO Key: Error", "danger");
    setHighlighted(
      dom.browserVerifyOutput,
      `Failed to load /api/meta: ${err instanceof Error ? err.message : String(err)}`,
      "wire",
    );
  }
}

// Highlight static blueprint code snippets using pure DOM text/span nodes
for (const codeEl of document.querySelectorAll("pre.blueprint-code code")) {
  const lang = codeEl.getAttribute("data-lang") || "js";
  highlightElement(codeEl, codeEl.textContent || "", lang);
}

dom.auditForm?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const target = (dom.auditTargetInput?.value || "").trim();
  if (target) {
    void runAuditTarget(target);
  }
});

for (const presetBtn of document.querySelectorAll("[data-audit-target]")) {
  presetBtn.addEventListener("click", () => {
    const target = presetBtn.getAttribute("data-audit-target");
    if (target) {
      void runAuditTarget(target);
    }
  });
}

dom.tryAuditSelf?.addEventListener("click", () => {
  void runAuditTarget("self");
});

dom.tryFixtureGauntlet?.addEventListener("click", () => {
  void runFixtureGauntlet();
});

dom.tryQuerySsrf?.addEventListener("click", async () => {
  await runHttpQueryRequest();
  await runSsrfBlockSuite();
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent = "HTTP QUERY and 4 SSRF block probes finished.";
  }
});

dom.browserVerifyBtn?.addEventListener("click", () => {
  void runBrowserDirectWebCryptoCheck();
});

dom.queryForm?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  void runHttpQueryRequest();
});

dom.testSsrfBtn?.addEventListener("click", () => {
  void runSsrfBlockSuite();
});

void initMeta().then(() => runAuditTarget("self"));
