const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const input = JSON.parse(fs.readFileSync(0,"utf8"));

async function clients(browser) {
  const context=await browser.newContext({viewport:{width:1370,height:850}});
  const desk=await context.newPage();
  const errors=[];
  desk.on("pageerror",e=>errors.push(e.name));
  desk.on("dialog",d=>d.accept());
  desk.setDefaultTimeout(15000);
  await desk.goto(input.url);
  const ready=()=>desk.waitForFunction(()=>document.body.getAttribute("aria-busy")==="false" &&
    document.querySelector("#sync").textContent.startsWith("同期 "));
  await ready();
  assert(!desk.url().includes("#"));
  assert.equal(await desk.evaluate(()=>localStorage.length+sessionStorage.length),0);
  await desk.locator("#sessions button").filter({hasText:input.run}).click();
  await desk.waitForFunction(id=>document.querySelector("#run").textContent.includes(id),input.run);
  await ready();
  await desk.click("#takeover");
  await desk.waitForFunction(()=>document.querySelector("#run").textContent.includes("人間が操作中"));
  await ready();
  await desk.click("#diff");
  await desk.waitForFunction(()=>document.querySelector("#patch").textContent.includes("+eta = 4"));
  await ready();
  fs.unlinkSync(input.file);
  await desk.click("#diff");
  await desk.waitForFunction(()=>document.querySelector("#patch").textContent.includes("+++ /dev/null"));
  await ready();
  await desk.click("#rewind");
  await ready();
  assert.equal(fs.readFileSync(input.file,"utf8"),"eta = 1\n");
  await desk.fill("#message","What was the previous ETA?");
  await desk.click("#send");
  await desk.waitForFunction(()=>document.querySelectorAll("#feed article").length===6);
  await ready();
  assert((await desk.textContent("#feed")).includes("E2E_FAKE_QWEN4_OK"));
  await context.setOffline(true);
  await desk.waitForFunction(()=>document.querySelector("#sync").textContent.includes("未同期"));
  assert(await desk.isDisabled("#rewind"));
  await context.setOffline(false);
  await ready();
  assert.equal(await desk.locator("#feed article").count(),6);
  await desk.setViewportSize({width:390,height:844});
  assert(await desk.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  assert.deepEqual(errors,[]);
  await context.close();
  console.log("Chrome: CLI run visible, takeover, diff, chat, disconnect and mobile layout passed");
}

async function sign(browser) {
  const page=await browser.newPage();
  page.setDefaultTimeout(15000);
  const session=await page.context().newCDPSession(page);
  await session.send("WebAuthn.enable");
  await session.send("WebAuthn.addVirtualAuthenticator",{options:{
    protocol:"ctap2",transport:"internal",hasResidentKey:true,hasUserVerification:true,
    isUserVerified:true,automaticPresenceSimulation:true
  }});
  const notices=[];
  page.on("dialog",async d=>{
    if(d.type()==="alert") {
      notices.push(d.message());
      console.log("Console notice:",d.message().slice(0,140));
    }
    await d.accept();
  });
  await page.goto(input.hub);
  await page.fill("#inp-token",input.token);
  await page.click("#btn-refresh");
  const row=page.locator("#approvals-tbody tr").filter({hasText:"uv-check"});
  const button=row.locator("button");
  await button.waitFor();
  await page.fill("#inp-enroll",input.code);
  await page.click("#btn-uv");
  await page.waitForFunction(()=>document.querySelector("#devices-tbody").textContent.includes("uv-"));
  const upload=value=>page.setInputFiles("#patch",{name:"review.diff",mimeType:"text/plain",buffer:Buffer.from(value)});
  await upload(input.patch+"changed");
  const dialog=page.waitForEvent("dialog");
  await button.click();
  assert.equal((await dialog).message(),"Diff mismatch");
  assert((await row.textContent()).includes("pending"));
  await upload(input.patch);
  const preview=page.waitForEvent("dialog");
  await button.click();
  assert.match((await preview).message(),/Review the displayed diff/);
  assert.equal(await page.textContent("#patch-view"),input.patch);
  await button.click();
  await page.waitForFunction(()=>document.querySelector("#approvals-tbody").textContent.includes("hardware_biometric_visual_diff"));
  assert.equal(notices.length,2);
  assert((await row.textContent()).includes("approved"));
  await page.close();
  console.log("Chrome: virtual WebAuthn UV, wrong diff refused, matching patch reviewed and signed");
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROME_BIN || "/usr/bin/google-chrome"});
  try {
    await clients(browser);
    await require("./pagination.cjs")(browser,input.url);
    await sign(browser);
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1});
