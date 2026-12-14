"use strict";
const assert=require("node:assert/strict");

// Exercise the shipped Desk against short pages. No target action reaches the Hub.
module.exports=async function pagination(browser,url) {
  const page=await browser.newPage();
  page.setDefaultTimeout(8000);
  const failures=[], mutations=[], cursors=[];
  const row=(session_id,run_id="",parent_session_id="")=>
    ({session_id,run_id,parent_session_id,title:session_id,status:run_id?"running":""});
  const head=[row("new","r1","parent"),row("old","r0")];
  const tail=[row("old","r2"),row("empty"),row("parent","rp")];
  const last=[row("deep","r3")];
  let hit="r2";
  let mode="ok", lastRun="", lastSession="";
  page.on("pageerror",e=>failures.push(e.message));
  await page.route("**/op",async route=>{
    const op=route.request().postDataJSON();
    let result;
    switch (op.cmd) {
    case "sessions": {
      const cursor=op.cursor || "";
      cursors.push(cursor);
      if (cursor && mode==="failed")
        return route.fulfill({status:503,json:{error:"page unavailable"}});
      if (cursor==="") result={sessions:head,has_more:true,next_cursor:"next_1"};
      else if (cursor==="next_1") result={sessions:mode==="deleted"?tail.slice(1):tail,
        has_more:true,next_cursor:mode==="cycle"?"next_1":"next_2"};
      else if (cursor==="next_2") result={sessions:last,has_more:false,next_cursor:""};
      else throw Error("unknown cursor");
      break;
    }
    case "search": result={results:[{session_id:"old",run_id:hit,text_content:"exact hit"}]}; break;
    case "events": lastSession=op.target; result={events:[{event_id:1,kind:"user_msg",
      text_content:"history "+op.target,created_at:1}]}; break;
    case "run": lastRun=op.target; result={status:"running",run_id:op.target}; break;
    case "trace": result={run_id:op.target}; break;
    case "usage": result={usage_report:{settled_micro_usd:0,reserved_micro_usd:0},remaining_micro_usd:10}; break;
    case "approvals": result={approvals:[]}; break;
    default: mutations.push(op.cmd); return route.fulfill({status:400,json:{error:"unexpected action"}});
    }
    return route.fulfill({json:{project:"fixture",hub:"http://127.0.0.1",result}});
  });
  const idle=()=>page.waitForFunction(()=>document.body.getAttribute("aria-busy")==="false");
  const click=async selector=>{await page.click(selector);await idle();};
  async function search(id) {
    hit=id;
    await page.fill("#query","history");
    await click("#find button");
    cursors.length=0;
    await click("#hits button");
  }
  async function target(session,run) {
    assert.equal(await page.textContent("#session"),session);
    assert.equal(lastSession,session);
    assert.equal(await page.isEnabled("#send"),true);
    assert.equal(await page.isEnabled("#cancel"),!!run);
    if (run) {
      assert.equal(lastRun,run);
      assert.equal((await page.textContent("#run")).split("\n")[0],run);
    }
  }
  async function unavailable() {
    assert.equal(await page.textContent("#session"),"old");
    for (const id of ["send","estimate","fork","takeover","give","cancel","diff","snapshot","rewind"])
      assert(await page.isDisabled("#"+id),id);
    assert(await page.isVisible("#notice"));
  }
  try {
    await page.goto(url);
    await idle();
    await target("new","r1");
    assert.deepEqual(cursors,[""]);
    await click("#parent");
    await target("parent",null);
    await click("#refresh");
    await target("parent",null);
    await click("#sessions button:has-text('empty')");
    await target("empty",null);
    await click("#refresh");
    await target("empty",null);
    await search("r2");
    await target("old","r2");
    await click("#more");
    await target("old","r2");
    assert(await page.isHidden("#more"));
    assert.equal(await page.locator("#sessions button").count(),6);
    assert.equal(await page.locator("#sessions .selected").count(),1);
    cursors.length=0;
    await page.waitForResponse(res=>res.url().endsWith("/op") &&
      res.request().postDataJSON().cursor==="next_1");
    await idle();
    assert.deepEqual(cursors,["","next_1"]);
    await target("old","r2");
    mode="failed";
    await click("#refresh");
    await unavailable();
    mode="ok";
    await click("#refresh");
    await target("old","r2");
    mode="cycle";
    await click("#refresh");
    await unavailable();
    mode="deleted";
    await click("#refresh");
    await unavailable();
    assert.equal(lastRun,"r2");
    await page.locator("#compose").dispatchEvent("submit");
    await idle();
    assert.deepEqual(mutations,[]);
    mode="ok";
    await click("#refresh");
    await target("old","r2");
    // #197: the first cursor and the old, exhausted last page are unchanged.
    assert(await page.isHidden("#more"));
    await click("#sessions button:has-text('new')");
    await target("new","r1");
    tail.push(row("old","fresh"));
    await search("fresh");
    assert.deepEqual(cursors,["","next_1"],"revisit the middle page for an uncached run");
    await target("old","fresh");
    await click("#more");
    assert(await page.isHidden("#more"));
    last.push(row("old","later"));
    await search("later");
    await unavailable();
    assert.deepEqual(cursors,["","next_1"],"one continuation at a time");
    assert(await page.isVisible("#more"));
    await click("#more");
    await target("old","later");
    cursors.length=0;
    await click("#refresh");
    assert.deepEqual(cursors,["","next_2"],"known target needs only its page and the first");
    await target("old","later");
    // A failed or invalid continuation must not activate a different run.
    mode="failed";
    await search("missing");
    await unavailable();
    mode="cycle";
    await click("#refresh");
    await unavailable();
    mode="ok";
    await click("#refresh");
    await click("#more");
    await unavailable();
    assert.equal(lastRun,"later");
    await page.locator("#compose").dispatchEvent("submit");
    await idle();
    assert.deepEqual(mutations,[]);
    assert.deepEqual(failures,[]);
  } finally { await page.close(); }
  console.log("Chrome: pagination, exact search, parent, empty run, refresh and missing target passed");
};
