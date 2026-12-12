"use strict";

// Active device key held strictly in memory; never auto-paired silently during approval (#1, #24-4).
let activeDevice = null;

function currentToken() {
  const el = document.getElementById("inp-token");
  return el ? el.value.trim() : "";
}

async function apiJSON(method, path, body) {
  const tok = currentToken();
  const opts = { method, headers: {} };
  if (tok) {
    opts.headers["Authorization"] = `Bearer ${tok}`;
  }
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

const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_ORDER = P256_ORDER >> 1n;

function normalizeLowSP256(sSlice) {
  let s = 0n;
  for (const b of sSlice) s = (s << 8n) | BigInt(b);
  if (s > P256_HALF_ORDER) s = P256_ORDER - s;
  const out = new Uint8Array(sSlice.length);
  for (let i = out.length - 1; i >= 0; i--) {
    out[i] = Number(s & 0xffn);
    s >>= 8n;
  }
  return out;
}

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
  const s = encInt(normalizeLowSP256(bytes.slice(half)));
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

async function pairBrowserDeviceExplicit() {
  const enrollEl = document.getElementById("inp-enroll");
  const enrollCode = enrollEl ? enrollEl.value.trim() : "";
  if (!enrollCode) {
    throw new Error("1-time CLI enrollment code required to pair a new device");
  }
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
  const b64 = btoa(String.fromCharCode(...new Uint8Array(spki)));
  const lines = b64.match(/.{1,64}/g) || [];
  const pem = `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;
  const devId = `pwa-${Date.now().toString(36)}`;

  await apiJSON("POST", "/api/v1/devices", {
    enrollment_code: enrollCode,
    device_id: devId,
    device_kind: "web_browser",
    device_label: "Explicitly Enrolled Browser Key (device_key)",
    public_key_pem: pem,
  });
  if (enrollEl) enrollEl.value = "";
  activeDevice = { deviceId: devId, privateKey: kp.privateKey };
  await refreshAll();
}

async function signAndApprove(approvalId, riskBps) {
  // Never implicitly register a device during approval (#24-4)
  if (!activeDevice) {
    throw new Error("No active paired device in this tab. Pair explicitly with a 1-time enrollment code first.");
  }
  if (riskBps >= 7500) {
    throw new Error("High-risk (>=7500 bps) approvals require a hardware WebAuthn UV=1 authenticator assertion.");
  }
  const ch = await apiJSON("POST", `/api/v1/approvals/${encodeURIComponent(approvalId)}/challenge`, {
    device_id: activeDevice.deviceId,
  });
  const msgBytes = new TextEncoder().encode(ch.signing_message);
  const rawSig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, activeDevice.privateKey, msgBytes);
  const derSig = p1363ToAsn1Der(rawSig);

  await apiJSON("POST", `/api/v1/approvals/${encodeURIComponent(approvalId)}`, {
    device_id: activeDevice.deviceId,
    challenge_id: ch.challenge.challenge_id,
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
    tdSc.textContent = `${a.action_scope} → ${a.target_resource} · ${a.run_id || "—"} · ${new Date(a.expires_at*1000).toISOString()}`;
    const tdRk = document.createElement("td");
    tdRk.textContent = String(a.risk_score_bps);
    const tdSt = document.createElement("td");
    tdSt.textContent = a.status;
    const tdBtn = document.createElement("td");
    if (a.status === "pending") {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "primary";
      btn.textContent = "Sign Challenge";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          if (a.risk_score_bps >= 7500 || a.action_scope === "trust_core_override") await verifyApproval(a);
          else if (confirm(tdSc.textContent)) await signAndApprove(a.approval_id, a.risk_score_bps);
        } catch (e) { alert(e.message); } finally { btn.disabled = false; }
      });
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

const b64 = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer)));
async function pairAuthenticator() {
  const el = document.getElementById("inp-enroll");
  if (!el.value.trim()) throw new Error("Enrollment code required");
  const device = await navigator.credentials.create({publicKey: {
    rp: {name: "LeanRein"}, challenge: crypto.getRandomValues(new Uint8Array(32)),
    user: {id: crypto.getRandomValues(new Uint8Array(16)), name: "operator", displayName: "LeanRein operator"},
    pubKeyCredParams: [{type: "public-key", alg: -7}], authenticatorSelection: {userVerification: "required"}
  }});
  const spki = device.response.getPublicKey();
  if (!spki || device.response.getPublicKeyAlgorithm() !== -7) throw new Error("ES256 required");
  const id = "uv-" + device.id;
  await apiJSON("POST", "/api/v1/devices", {
    enrollment_code: el.value.trim(), device_id: id, device_label: "WebAuthn ES256",
    public_key_pem: "-----BEGIN PUBLIC KEY-----\n" + b64(spki) + "\n-----END PUBLIC KEY-----\n"
  });
  el.value = "";
  document.getElementById("uv-id").value = id;
  await refreshAll();
}

// Convert the authenticator's DER pair to canonical low-S via the same P-256 path as WebCrypto.
function canonicalSignature(buffer) {
  const bytes = new Uint8Array(buffer), pair = new Uint8Array(64);
  let pos = 2;
  if (bytes[0] !== 48 || bytes[1] !== bytes.length-2) throw new Error("Invalid ES256 sequence");
  for (const end of [32,64]) {
    if (bytes[pos++] !== 2) throw new Error("Invalid ES256 integer");
    const size = bytes[pos++];
    if (!size || size > 33 || (size === 33 && bytes[pos] !== 0)) throw new Error("Invalid ES256 length");
    pair.set(bytes.slice(pos+Math.max(0,size-32),pos+size),end-Math.min(size,32));
    pos += size;
  }
  if (pos !== bytes.length) throw new Error("Trailing signature data");
  return toHex(p1363ToAsn1Der(pair));
}

async function verifyApproval(a) {
  const id = document.getElementById("uv-id").value.trim();
  const token = currentToken();
  if (!navigator.onLine || !id.startsWith("uv-")) throw new Error("Connect an enrolled authenticator");
  const reply = await apiJSON("POST", `/api/v1/approvals/${encodeURIComponent(a.approval_id)}/challenge`, {device_id:id});
  const ch = reply.challenge;
  if (a.status !== "pending" || ch.project_id !== a.project_id || ch.target_approval_id !== a.approval_id ||
      ch.action_scope !== a.action_scope || ch.target_resource !== a.target_resource ||
      ch.canonical_args_hash !== a.canonical_args_hash || ch.summary_sha256 !== a.summary_sha256)
    throw new Error("Review changed. Refresh before signing.");
  let hash = "";
  if (a.action_scope === "trust_core_override") {
    const file = document.getElementById("patch").files[0];
    if (!file || file.size > 524288) throw new Error("Select a UTF-8 diff up to 512 KiB");
    const bytes = await file.arrayBuffer();
    const range = ch.canonical_args_hash.split(":")[0];
    const prefix = /^[a-f0-9]{40}\.\.[a-f0-9]{40}$/.test(range) ? range+"\n" : "";
    const bound = await new Blob([prefix,bytes]).arrayBuffer();
    hash = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256",bound)));
    if (!ch.canonical_args_hash.endsWith(":"+hash)) throw new Error("Diff mismatch");
    const preview = document.getElementById("patch-view");
    preview.textContent = new TextDecoder("utf-8",{fatal:true}).decode(bytes);
    if (preview.dataset.hash !== hash + a.approval_id) {
      preview.dataset.hash = hash + a.approval_id;
      throw new Error("Review the displayed diff and select Sign again");
    }
  }
  if (!confirm([a.project_id,a.run_id,a.approval_id,a.action_scope,a.target_resource,ch.canonical_args_hash,
               new Date(ch.expires_at*1000).toISOString()].join("\n"))) return;
  const credential = await navigator.credentials.get({publicKey: {
    challenge: new TextEncoder().encode(reply.signing_message), userVerification:"required",
    allowCredentials:[{type:"public-key", id:Uint8Array.from(atob(id.slice(3).replaceAll("-","+").replaceAll("_","/")), c=>c.charCodeAt(0))}]
  }});
  const sig = credential.response;
  if (!navigator.onLine || token !== currentToken() || Date.now() >= ch.expires_at*1000) throw new Error("Refresh required");
  await apiJSON("POST", `/api/v1/approvals/${encodeURIComponent(a.approval_id)}`, {
    device_id:id, challenge_id:ch.challenge_id, webauthn_assertion: {
      rp_id:location.hostname, authenticator_data_b64:b64(sig.authenticatorData),
      client_data_json_b64:b64(sig.clientDataJSON), signature_hex:canonicalSignature(sig.signature), displayed_diff_sha256:hash
    }
  });
  await refreshAll();
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("inp-token").addEventListener("input", () => {
    activeDevice = null;
    for (const id of ["devices-tbody","approvals-tbody","status-list","audit-box","patch-view"]) clearNode(document.getElementById(id));
    document.getElementById("patch-view").dataset.hash = "";
  });
  document.getElementById("btn-uv")?.addEventListener("click", () => pairAuthenticator().catch(e=>alert(e.message)));
  document.getElementById("btn-refresh").addEventListener("click", () => refreshAll().catch((e) => alert(e.message)));
  document.getElementById("btn-pair").addEventListener("click", () => pairBrowserDeviceExplicit().catch((e) => alert(e.message)));
  document.getElementById("btn-sim-approval").addEventListener("click", async () => {
    await apiJSON("POST", "/api/v1/approvals", {
      action_scope: "tool_call",
      side_effect_class: "write_external",
      target_resource: "webhook:notify",
    });
    await refreshAll();
  });
});
