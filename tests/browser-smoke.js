'use strict';
// Optional development dependency: npm install --no-save playwright
// Start python -m http.server 8765 --bind 127.0.0.1 first.
const {chromium}=require('playwright');const assert=require('node:assert/strict');const fs=require('node:fs/promises');
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_PATH||undefined,args:['--no-sandbox']});
 try{
 const page=await browser.newPage({viewport:{width:1440,height:900},acceptDownloads:true});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto('http://127.0.0.1:8765/');
 await page.getByRole('button',{name:'Analyze headers'}).click();
 assert.equal(await page.locator('#error').isVisible(),true);
 await page.getByRole('button',{name:'Load example'}).click();
 assert.equal(await page.locator('#score').textContent(),'43%');
 assert.equal(await page.locator('.finding').count(),7);
 await page.selectOption('#filter','attention');
 assert.equal(await page.locator('.finding').count(),4);
 const downloadPromise=page.waitForEvent('download');
 await page.getByRole('button',{name:'Export JSON'}).click();
 const dl=await downloadPromise;const data=JSON.parse(await fs.readFile(await dl.path(),'utf8'));
 assert.equal(data.coverage,43);assert.ok(!JSON.stringify(data).includes('REDACTED'));
 await page.locator('#headers').fill('Content-Type: text/html\nSet-Cookie: name=SECRET_TOKEN; Secure; HttpOnly; SameSite=Lax');
 assert.equal(await page.locator('#results').isVisible(),false);
 await page.getByRole('button',{name:'Analyze headers'}).click();
 assert.ok(!(await page.locator('#results').innerText()).includes('SECRET_TOKEN'));
 await page.getByRole('button',{name:'Clear',exact:true}).click();
 assert.equal(await page.locator('#headers').inputValue(),'');
 assert.equal(await page.locator('#empty').isVisible(),true);
 await page.getByRole('button',{name:'Load example'}).click();
 await page.screenshot({path:'/tmp/securelens-desktop.png',fullPage:true});
 await page.setViewportSize({width:375,height:812});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 await page.screenshot({path:'/tmp/securelens-mobile.png',fullPage:true});
 assert.deepEqual(errors,[]);
 console.log('PASS: desktop workflow, validation, sample, filters, export, secret redaction, reset, mobile overflow, no page errors.');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
