const {chromium} = require('playwright-core');
const assert = require('node:assert/strict');
const fs = require('node:fs');
(async()=>{
  const {url,token,project,version} = JSON.parse(fs.readFileSync(0,'utf8'));
  const browser = await chromium.launch({executablePath: process.env.CHROME_BIN || '/usr/bin/google-chrome'});
  try {
    for (const width of [1280,390]) {
      const page = await browser.newPage({viewport:{width,height:830}});
      const errors=[];
      page.on('pageerror', e => errors.push(e.name));
      await page.goto(url);
      await page.fill('#inp-token',token);
      await page.click('#btn-refresh');
      await page.waitForFunction(p=>document.querySelector('#status-list').textContent.includes(p+' (ready)'), project);
      assert.equal(await page.textContent('#ver-badge'),'v'+version);
      assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
      assert.deepEqual(errors,[]);
      await page.close();
    }
    console.log('PWA connected on desktop and mobile with a session token');
  } finally { await browser.close(); }
})().catch(e=>{console.error(e); process.exitCode=1});
