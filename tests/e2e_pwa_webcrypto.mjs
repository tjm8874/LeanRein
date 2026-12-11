// Out-of-process Web/Mobile PWA + Real W3C WebCrypto P-256 E2E Verifier (Gate 5 Pillar 6).
// Fetches `/`, `/app.js`, `/styles.css`, and `/manifest.json` from the live `leanrein serve`
// binary and executes `app.js` in a minimal DOM harness backed by Node's native `fetch`
// and `crypto.subtle` (ECDSA P-256 + BigInt low-S normalization).

import assert from "node:assert/strict";
import vm from "node:vm";

const [baseURL, sessionToken, enrollCode, highRiskApprovalID] = process.argv.slice(2);
if (!baseURL || !sessionToken || !enrollCode || !highRiskApprovalID) {
  console.error("Usage: node e2e_pwa_webcrypto.mjs <baseURL> <sessionToken> <enrollCode> <highRiskApprovalID>");
  process.exit(2);
}

// 1. Verify all 4 static PWA assets are served by the live binary with strict CSP & zero leaks
for (const path of ["/", "/app.js", "/styles.css", "/manifest.json"]) {
  const res = await fetch(`${baseURL}${path}`);
  assert.equal(res.status, 200, `GET ${path} returned ${res.status}`);
  const csp = res.headers.get("content-security-policy") || "";
  assert.ok(csp.includes("script-src 'self'"), `missing strict CSP on ${path}: ${csp}`);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
}

const appJsSource = await (await fetch(`${baseURL}/app.js`)).text();

// 2. Minimal DOM harness sufficient for `web/app.js` (zero innerHTML sinks, pure createElement/textContent)
class MiniElement {
  constructor(tag, id = "") {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.value = "";
    this.textContent = "";
    this.className = "";
    this.type = "";
    this.scope = "";
    this.children = [];
    this.listeners = new Map();
  }
  get firstChild() {
    return this.children[0] || null;
  }
  appendChild(child) {
    this.children.push(child);
    return child;
  }
  append(...nodes) {
    for (const n of nodes) this.children.push(n);
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) this.children.splice(idx, 1);
    return child;
  }
  addEventListener(ev, fn) {
    if (!this.listeners.has(ev)) this.listeners.set(ev, []);
    this.listeners.get(ev).push(fn);
  }
  async click() {
    for (const fn of this.listeners.get("click") || []) {
      await fn();
    }
  }
}

const elementsById = new Map([
  ["inp-token", new MiniElement("input", "inp-token")],
  ["inp-enroll", new MiniElement("input", "inp-enroll")],
  ["ver-badge", new MiniElement("span", "ver-badge")],
  ["status-list", new MiniElement("dl", "status-list")],
  ["devices-tbody", new MiniElement("tbody", "devices-tbody")],
  ["approvals-tbody", new MiniElement("tbody", "approvals-tbody")],
  ["audit-box", new MiniElement("pre", "audit-box")],
  ["btn-refresh", new MiniElement("button", "btn-refresh")],
  ["btn-pair", new MiniElement("button", "btn-pair")],
  ["btn-sim-approval", new MiniElement("button", "btn-sim-approval")],
]);

const docListeners = new Map();
const fakeDocument = {
  getElementById(id) {
    return elementsById.get(id) || null;
  },
  createElement(tag) {
    return new MiniElement(tag);
  },
  addEventListener(ev, fn) {
    docListeners.set(ev, fn);
  },
};

// Browser-equivalent same-origin fetch wrapper (attaches Origin on non-GET/HEAD requests)
async function browserSameOriginFetch(relPath, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const headers = { ...(opts.headers || {}) };
  if (method !== "GET" && method !== "HEAD") {
    headers["Origin"] = baseURL;
  }
  return fetch(`${baseURL}${relPath}`, { ...opts, method, headers });
}

const alerts = [];
const sandbox = {
  document: fakeDocument,
  fetch: browserSameOriginFetch,
  crypto: globalThis.crypto,
  TextEncoder: globalThis.TextEncoder,
  Uint8Array: globalThis.Uint8Array,
  BigInt: globalThis.BigInt,
  btoa: globalThis.btoa,
  Date: globalThis.Date,
  Promise: globalThis.Promise,
  JSON: globalThis.JSON,
  String: globalThis.String,
  Number: globalThis.Number,
  Array: globalThis.Array,
  Error: globalThis.Error,
  encodeURIComponent: globalThis.encodeURIComponent,
  alert: (msg) => alerts.push(String(msg)),
};

vm.createContext(sandbox);
vm.runInContext(appJsSource, sandbox, { filename: "web/app.js" });
docListeners.get("DOMContentLoaded")();

// Configure browser session_token in PWA token input
elementsById.get("inp-token").value = sessionToken;
await sandbox.refreshAll();
assert.equal(elementsById.get("ver-badge").textContent, "v1.17.3");

// 3. (#24-4) Attempting to approve BEFORE explicit pairing MUST reject without auto-pairing!
await assert.rejects(
  () => sandbox.signAndApprove("any-appr", 4500),
  /No active paired device/,
);
const devsBefore = elementsById.get("devices-tbody").children.length;

// 4. Pair browser WebCrypto P-256 key explicitly with 1-time CLI enrollment code
elementsById.get("inp-enroll").value = enrollCode;
await sandbox.pairBrowserDeviceExplicit();
assert.equal(elementsById.get("inp-enroll").value, "", "enrollment code input should clear after use");
assert.equal(elementsById.get("devices-tbody").children.length, devsBefore + 1);

// 5. Simulate low/medium-risk (< 7500 bps) approval from PWA & sign 1-time challenge via WebCrypto P-256 low-S!
await elementsById.get("btn-sim-approval").click();
const approvalRows = elementsById.get("approvals-tbody").children;
let pendingLowRow = null;
for (const tr of approvalRows) {
  const apprId = tr.children[0].textContent;
  const risk = Number(tr.children[2].textContent);
  const st = tr.children[3].textContent;
  if (st === "pending" && risk < 7500 && apprId !== highRiskApprovalID) {
    pendingLowRow = tr;
    break;
  }
}
assert.ok(pendingLowRow, "expected pending <7500 bps approval row in PWA table");
const lowApprID = pendingLowRow.children[0].textContent;

await sandbox.signAndApprove(lowApprID, 4500);
let decidedRow = null;
for (const tr of elementsById.get("approvals-tbody").children) {
  if (tr.children[0].textContent === lowApprID) decidedRow = tr;
}
assert.ok(decidedRow);
assert.equal(decidedRow.children[3].textContent, "approved");
assert.equal(decidedRow.children[4].textContent, "device_key");

// 6. (#1) High-risk (>= 7500 bps) approval MUST refuse plain browser key signing in PWA!
await assert.rejects(
  () => sandbox.signAndApprove(highRiskApprovalID, 7500),
  /High-risk \(>=7500 bps\) approvals require a hardware WebAuthn UV=1/,
);

// 7. Revoke the paired PWA browser device via the live Revoke button!
let revokedClicked = false;
for (const tr of elementsById.get("devices-tbody").children) {
  if (tr.children[0].textContent.includes("pwa-") && tr.children[3].textContent === "active") {
    const btn = tr.children[4].children[0];
    await btn.click();
    revokedClicked = true;
    break;
  }
}
assert.ok(revokedClicked, "expected active pwa-* device Revoke button");
await assert.rejects(
  () => sandbox.signAndApprove(lowApprID, 4500),
  /No active paired device/,
);

console.log("[Gate 5 PWA E2E] OK: live Web/Mobile PWA + WebCrypto P-256 low-S challenge signing, high-risk guard & revocation verified.");
