"use strict";
const $ = id => document.getElementById(id);
const access = location.hash.slice(1);
history.replaceState(null,"","/");
let session = "", run = "", rows = [], syncTimer, delay = 4000, connected = false, busy = false;
let patch = null, replayKey = crypto.randomUUID();
const terminal = status => ["completed","failed","cancelled"].includes(status);
const pretty = value => JSON.stringify(value,null,2);
function notice(message="") {
  if (!message) $("notice").dataset.disconnected="";
  $("notice").hidden = !message;
  $("notice").textContent = message;
}
function button(label,fn) {
  const b = document.createElement("button");
  b.textContent = label;
  b.onclick = ()=>task(fn);
  return b;
}
function resetReview() {
  patch=null;
  $("patch").textContent="";
  $("rewind").disabled=true;
}
async function api(cmd,fields={}) {
  const res=await fetch("/op",{method:"POST",cache:"no-store",headers:{
    "Content-Type":"application/json","Authorization":"Bearer "+access
  },body:JSON.stringify({cmd,...fields}),signal:AbortSignal.timeout(cmd==="chat"?100000:20000)});
  const data=await res.json();
  if (!res.ok) throw Error(data.error || "処理に失敗しました");
  $("project").textContent=data.project+" · "+data.hub;
  $("project").href=data.hub;
  $("sign").href=data.hub;
  return data.result;
}
function select(s,r="") {
  if (s!==session || r!==run) {
    session=s; run=r;
    $("feed").replaceChildren();
    $("trace").textContent=$("response").textContent=$("run").textContent="";
    resetReview();
  }
}
function paintIndex() {
  $("sessions").replaceChildren();
  for (const row of rows) {
    if ($("filter").value && terminal(row.status)!==($("filter").value==="end")) continue;
    const b=button(row.title+"\n"+(row.run_id || row.session_id)+"  "+row.status,
      ()=>select(row.session_id,row.run_id));
    if (row.session_id===session && row.run_id===run) b.className="selected";
    $("sessions").append(b);
  }
}
function showEvents(events) {
  const feed=$("feed"), last=feed.lastElementChild?.dataset.id;
  const nodes=events.map(e=>{
    const a=document.createElement("article"), label=document.createElement("small");
    a.className=e.kind;
    a.dataset.id=e.event_id;
    label.textContent=e.kind+" · "+new Date(e.created_at*1000).toLocaleString()+" · #"+e.event_id;
    a.append(label,document.createTextNode(e.text_content));
    return a;
  });
  if (!nodes.length) nodes.push(document.createTextNode("質問や計画から始めましょう。実行登録は Act で明示します。"));
  feed.replaceChildren(...nodes);
  if (last!==feed.lastElementChild?.dataset.id) feed.scrollTop=feed.scrollHeight;
  $("fork").disabled=!events.length;
}
function showApprovals(data) {
  const pending=data.approvals.filter(a=>a.status==="pending");
  $("count").textContent=pending.length;
  $("approvals").replaceChildren();
  for (const a of pending) {
    const card=document.createElement("div");
    card.textContent=[a.approval_id,a.run_id,a.action_scope,a.target_resource,
      "期限 "+new Date(a.expires_at*1000).toLocaleString(),a.summary_sha256].join("\n");
    card.append(button("拒否",async()=>{
      if (connected && navigator.onLine && confirm(a.approval_id+" を拒否しますか？"))
        await api("reject",{target:a.approval_id,confirm:a.summary_sha256});
    }));
    $("approvals").append(card);
  }
}
async function refresh() {
  const index=await api("sessions");
  rows=index.sessions;
  const row=rows.find(s=>s.session_id===session&&s.run_id===run) || rows.find(s=>s.session_id===session) || rows[0];
  if (!row) throw Error("会話がありません");
  select(row.session_id,row.run_id);
  paintIndex();
  $("title").textContent=row.title;
  $("session").textContent=session;
  $("parent").hidden=!row.parent_session_id;
  $("parent").onclick=()=>task(()=>select(row.parent_session_id));
  const [events,usage,approvals]=await Promise.all([api("events",{target:session}),api("usage"),api("approvals")]);
  // Replay visible history from zero to remove revoked or tombstoned entries.
  showEvents(events.events);
  const usd=n=>"$"+(n/1000000).toFixed(4);
  $("budget").textContent="使用 "+usd(usage.usage_report.settled_micro_usd)+" · 予約 "+
    usd(usage.usage_report.reserved_micro_usd)+" · 残り "+usd(usage.remaining_micro_usd);
  showApprovals(approvals);
  const state=run ? await api("run",{target:run}) : null;
  $("run").textContent=state?[run,state.status,state.stop_reason,state.human_takeover?"人間が操作中":""].filter(Boolean).join("\n"):"実行未登録";
  const tests=events.events.filter(e=>e.run_id===run && e.kind==="tool_result");
  $("trace").textContent=run?pretty({tool_results:tests,trace:await api("trace",{target:run})}):"";
  for (const id of ["cancel","takeover","give"]) $(id).disabled=!run || terminal(state.status);
  for (const id of ["diff","snapshot"]) $(id).disabled=!run;
  connected=true;
  $("sync").textContent="同期 "+new Date().toLocaleTimeString();
  delay=4000;
}
function disconnected() {
  connected=false;
  resetReview();
  $("approvals").replaceChildren();
  $("sync").textContent="未同期 · 再接続を待機中";
  delay=Math.min(30000,delay*2);
}
async function task(fn, automatic=false) {
  if (busy) {
    if (!automatic) notice("同期中です。完了後に再操作してください。");
    return;
  }
  clearTimeout(syncTimer);
  busy=true;
  document.body.setAttribute("aria-busy","true");
  if (!automatic) document.querySelector("main").inert=true;
  if (!automatic) notice();
  try {
    if (fn) await fn();
    await refresh();
    if (automatic && $("notice").dataset.disconnected) notice();
  } catch(e) {
    disconnected();
    $("notice").dataset.disconnected=automatic?"yes":"";
    notice(e.message+"。状態を再確認してください。");
  } finally {
    document.querySelector("main").inert=false;
    document.body.setAttribute("aria-busy","false");
    busy=false;
    syncTimer=setTimeout(()=>task(null,true),delay);
  }
}
$("filter").onchange=paintIndex;
$("refresh").onclick=()=>task();
window.addEventListener("offline",disconnected);
window.addEventListener("online",()=>task());
$("find").onsubmit=e=>{
  e.preventDefault();
  task(async()=>{
    const result=await api("search",{text:$("query").value});
    $("hits").replaceChildren(...(result.results||[]).map(h=>button(h.text_content||h.snippet||h.session_id,()=>select(h.session_id))));
    if (!$("hits").children.length) $("hits").textContent="該当なし";
  });
};
$("fork").onclick=()=>task(async()=>{
  const child=prompt("新しい会話 ID");
  if (!child) return;
  await api("fork",{target:session,after:Number($("feed").lastElementChild.dataset.id),child});
  select(child);
});
$("mode").onchange=()=>{
  const mode=$("mode").value;
  $("model").textContent=mode==="act"?"ホスト管理 · 自動実行なし":"local-qwen4 · 直近12件まで";
  $("send").textContent={act:"登録する",plan:"計画を作る",ask:"質問する"}[mode];
};
$("message").oninput=()=>{ replayKey=crypto.randomUUID(); };
$("estimate").onclick=()=>task(async()=>{
  $("response").textContent=pretty(await api("submit",{mode:"plan",session,key:replayKey,text:$("message").value}));
});
$("compose").onsubmit=e=>{
  e.preventDefault();
  task(async()=>{
    const mode=$("mode").value, text=$("message").value;
    if (mode==="act" && !confirm(session+" に登録しますか？")) return;
    const result=await api(mode==="act"?"submit":"chat",{mode,session,text,key:replayKey});
    if (mode==="act") {
      select(session,result.run_id);
      $("response").textContent="受付済み · "+result.run_id;
    }
    $("message").value="";
    replayKey=crypto.randomUUID();
    $("mode").value="ask";
    $("mode").onchange();
  });
};
for (const [id,cmd] of [["takeover","takeover"],["give","return-control"],["cancel","cancel"]]) {
  $(id).onclick=()=>task(async()=>{
    if (connected && run && confirm(run+" · "+$(id).textContent+"？")) await api(cmd,{target:run});
  });
}
for (const id of ["step","files"]) $(id).oninput=resetReview;
for (const cmd of ["snapshot","diff","rewind"]) $(cmd).onclick=()=>task(async()=>{
  if (!connected || !run) throw Error("再同期してください");
  if (cmd==="rewind" && (!patch || !confirm("Git 作業ツリー全体を復元します。外部作用と DB は対象外です。続けますか？"))) return;
  const data=await api(cmd,{target:run,step:Number($("step").value),
    paths:$("files").value.split("\n").filter(Boolean),confirm:patch?.review});
  resetReview();
  if (cmd==="diff") {
    patch=data;
    $("rewind").disabled=false;
    $("patch").replaceChildren();
    for (const [name,diff] of Object.entries(data.files)) {
      for (const line of [name,...(diff || "変更なし").split("\n")]) {
        const row=document.createElement("div");
        row.textContent=line;
        row.tabIndex=0;
        if (line.startsWith("+")) row.className="added";
        if (line.startsWith("-")) row.className="removed";
        $("patch").append(row);
      }
    }
  } else $("patch").textContent=pretty(data);
});
task();
