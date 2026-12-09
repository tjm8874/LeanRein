"use strict";

// Active non-extractable WebCrypto ECDSA P-256 keypair held strictly in browser memory (zero vendor API keys).
let activeDevice = null;

async function apiJSON(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function clearNode(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function addKV(dl, label, value) {
  const wrap = document.createElement("div");
  wrap.className = "kv-item";
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = value;
  wrap.append(dt, dd);
  dl.appendChild(wrap);
}

// Convert WebCrypto ECDSA P-256 raw IEEE P1363 (r||s, 64 bytes) signature into ASN.1 DER for Go ecdsa.VerifyASN1.
function p1363ToAsn1Der(rawBuf) {
  const bytes = new Uint8Array(rawBuf);
  const half = bytes.length / 2;
  const encInt = (slice) => {
    let i = 0;
    while (i < slice.length - 1 && slice[i] === 0) i++;
    const trimmed = slice.slice(i);
    if (trimmed[0] & 0x80) {
      const padded = new Uint8Array(trimmed.length + 1);
      padded.set(trimmed, 1);
      return padded;
    }
    return trimmed;
  };
  const r = encInt(bytes.slice(0, half));
  const s = encInt(bytes.slice(half));
  const seqLen = 2 + r.length + 2 + s.length;
  const der = new Uint8Array(2 + seqLen);
  let off = 0;
  der[off++] = 0x30;
  der[off++] = seqLen;
  der[off++] = 0x02;
  der[off++] = r.length;
  der.set(r, off);
  off += r.length;
  der[off++] = 0x02;
  der[off++] = s.length;
  der.set(s, off);
  return der;
}

function toHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function pairBrowserDevice() {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
  const b64 = btoa(String.fromCharCode(...new Uint8Array(spki)));
  const lines = b64.match(/.{1,64}/g) || [];
  const pem = `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;
  const devId = `pwa-${Date.now().toString(36)}`;

  await apiJSON("POST", "/api/v1/devices", {
    device_id: devId,
    device_kind: "smartphone_pwa",
    device_label: "Portable WebCrypto P-256 Hub",
    public_key_pem: pem,
    biometric_capable: true,
    visual_diff_capable: true,
  });
  activeDevice = { deviceId: devId, privateKey: kp.privateKey };
  await refreshAll();
}

async function signAndApprove(approvalId, scope) {
  if (!activeDevice) {
    await pairBrowserDevice();
  }
  const ch = await apiJSON("POST", `/api/v1/approvals/${encodeURIComponent(approvalId)}/challenge`, {
    device_id: activeDevice.deviceId,
  });
  const msgBytes = new TextEncoder().encode(ch.signing_message);
  const rawSig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, activeDevice.privateKey, msgBytes);
  const derSig = p1363ToAsn1Der(rawSig);
  const assurance = scope === "trust_core_override" ? "hardware_biometric_visual_diff" : "hardware_biometric";

  await apiJSON("POST", `/api/v1/approvals/${encodeURIComponent(approvalId)}`, {
    device_id: activeDevice.deviceId,
    challenge_id: ch.challenge.challenge_id,
    auth_assurance: assurance,
    signature_hex: toHex(derSig),
  });
  await refreshAll();
}

async function refreshAll() {
  const [st, us, devs, apprs] = await Promise.all([
    apiJSON("GET", "/api/v1/status"),
    apiJSON("GET", "/api/v1/usage"),
    apiJSON("GET", "/api/v1/devices"),
    apiJSON("GET", "/api/v1/approvals"),
  ]);

  document.getElementById("ver-badge").textContent = `v${st.version}`;
  const dl = document.getElementById("status-list");
  clearNode(dl);
  addKV(dl, "Project / State", `${st.project_id} (${st.state})`);
  addKV(dl, "Local Jev :8081 / Qwen4 :8082", `${st.local_decision_8081_ready ? "UP" : "OFF"} / ${st.local_worker_8082_ready ? "UP" : "OFF"}`);
  addKV(dl, "OpenRouter Keychain", st.openrouter_key_configured ? "Configured (Hub-only)" : "Not set");
  const settledUSD = ((us.usage_report?.settled_micro_usd || 0) / 1e6).toFixed(4);
  const remUSD = ((us.remaining_micro_usd || 0) / 1e6).toFixed(4);
  addKV(dl, "Today Spend / Remaining", `$${settledUSD} / $${remUSD}`);

  const dBody = document.getElementById("devices-tbody");
  clearNode(dBody);
  for (const d of devs.devices || []) {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.scope = "row";
    th.textContent = `${d.device_label} (${d.device_id})`;
    const tdKind = document.createElement("td");
    tdKind.textContent = d.device_kind;
    const tdCap = document.createElement("td");
    tdCap.textContent = `bio=${d.biometric_capable} diff=${d.visual_diff_capable}`;
    const tdSt = document.createElement("td");
    tdSt.textContent = d.status;
    const tdAct = document.createElement("td");
    if (d.status === "active") {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = "Revoke";
      btn.addEventListener("click", async () => {
        await apiJSON("DELETE", `/api/v1/devices/${encodeURIComponent(d.device_id)}`);
        if (activeDevice && activeDevice.deviceId === d.device_id) activeDevice = null;
        await refreshAll();
      });
      tdAct.appendChild(btn);
    } else {
      tdAct.textContent = "—";
    }
    tr.append(th, tdKind, tdCap, tdSt, tdAct);
    dBody.appendChild(tr);
  }

  const aBody = document.getElementById("approvals-tbody");
  clearNode(aBody);
  for (const a of apprs.approvals || []) {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.scope = "row";
    th.textContent = a.approval_id;
    const tdSc = document.createElement("td");
    tdSc.textContent = `${a.action_scope} → ${a.target_resource}`;
    const tdRk = document.createElement("td");
    tdRk.textContent = String(a.risk_score_bps);
    const tdSt = document.createElement("td");
    tdSt.textContent = a.status;
    const tdBtn = document.createElement("td");
    if (a.status === "pending") {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "primary";
      btn.textContent = "Sign & Approve";
      btn.addEventListener("click", () => signAndApprove(a.approval_id, a.action_scope).catch((e) => alert(e.message)));
      tdBtn.appendChild(btn);
    } else {
      tdBtn.textContent = a.auth_assurance || "decided";
    }
    tr.append(th, tdSc, tdRk, tdSt, tdBtn);
    aBody.appendChild(tr);
  }

  document.getElementById("audit-box").textContent = JSON.stringify(
    { instruction_files: st.instruction_files, egress_denied_recent: st.egress_denied_recent },
    null,
    2
  );
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btn-refresh").addEventListener("click", () => refreshAll());
  document.getElementById("btn-pair").addEventListener("click", () => pairBrowserDevice().catch((e) => alert(e.message)));
  document.getElementById("btn-sim-approval").addEventListener("click", async () => {
    await apiJSON("POST", "/api/v1/approvals", {
      action_scope: "scm_release",
      target_resource: "tag:v1.0.0",
      risk_score_bps: 7500,
    });
    await refreshAll();
  });
  refreshAll().catch((err) => {
    document.getElementById("audit-box").textContent = `Hub API error: ${err.message}`;
  });
});
