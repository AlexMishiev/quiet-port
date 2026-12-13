"use strict";
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const http=require("node:http");
const {chromium}=require(path.resolve(__dirname,"../../.venv/node_modules/playwright-core"));
const web=path.resolve(__dirname,"../../quiet_port/web");
const server=http.createServer((req,res)=>{
  const routes={"/":["index.html","text/html; charset=utf-8"],"/assets/ui.js":["ui.js","text/javascript; charset=utf-8"],"/assets/ui.css":["ui.css","text/css; charset=utf-8"]};
  const route=routes[req.url];
  if(!route){res.writeHead(404).end();return}
  res.writeHead(200,{"Content-Type":route[1]});res.end(fs.readFileSync(path.join(web,route[0])));
});
(async()=>{
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  const browser=await chromium.launch({channel:"msedge",headless:true});
  try{
    const page=await browser.newPage({viewport:{width:1400,height:870}});
    const errors=[];page.on("pageerror",error=>errors.push(error.message));
    await page.addInitScript(()=>{
      window.fakeStreams=[];
      window.EventSource=class Fake {
        constructor(url){this.url=url;this.handlers={};window.fakeStreams.push(this)}
        addEventListener(name,listener){this.handlers[name]=listener}
        emit(name,data){this.handlers[name]?.({data:JSON.stringify(data)})}
        close(){this.closed=true}
      };
    });
    await page.goto("http://127.0.0.1:"+server.address().port+"/");
    await page.waitForFunction(()=>window.fakeStreams.length===1);
    const result=await page.evaluate(()=>{
      const status=window.fakeStreams[0];
      const snapshot={initialized:true,unlocked:true,profiles:[{id:"fixture",name:"Graph test"}],rules:[],ports:[],vpn:{state:"offline",profile:null}};
      const strip=document.getElementById("vpnstatus");
      const box=()=>JSON.stringify({y:strip.getBoundingClientRect().y,h:strip.getBoundingClientRect().height});
      status.emit("status",snapshot);
      const before=box();
      const unopened=window.fakeStreams.length===1 && document.getElementById("vpn-traffic").hidden;
      snapshot.vpn={state:"online",profile:"fixture"}; status.emit("status",snapshot);
      const live=window.fakeStreams[1];
      live.emit("traffic",{active:true,profile:"fixture",session:1,rx_bytes:3072,tx_bytes:800,history:[[0,0],[1500,400]]});
      const sample={
        rx:document.getElementById("vpn-rx").textContent,
        tx:document.getElementById("vpn-tx").textContent,
        line:document.getElementById("vpn-rx-line").getAttribute("points"),
        shown:!document.getElementById("vpn-traffic").hidden,
        sameHeight:box()===before,
        rxTotal:document.getElementById("vpn-rx-total").textContent,
        txTotal:document.getElementById("vpn-tx-total").textContent,
        allTotal:document.getElementById("vpn-traffic-total").textContent,
        graphRatio:document.querySelector(".vpn-traffic-graph").getBoundingClientRect().height/strip.getBoundingClientRect().height,
        url:live.url
      };
      window.lockTrafficMock=()=>{status.emit("status",{...snapshot,unlocked:false});return live.closed&&document.getElementById("vpn-traffic").hidden};
      return {sample,unopened};
    });
    assert.equal(await page.locator("#vpn-traffic-tip").isVisible(),false);
    await page.locator("#vpn-traffic").hover();
    assert.equal(await page.locator("#vpn-traffic-tip").isVisible(),true);
    await page.setViewportSize({width:390,height:844});
    assert.ok(await page.evaluate(()=>{
      const strip=document.getElementById("vpnstatus").getBoundingClientRect();
      const graph=document.querySelector(".vpn-traffic-graph").getBoundingClientRect();
      const rates=document.querySelector(".vpn-traffic-totals").getBoundingClientRect();
      return graph.height/strip.height>=.84 && rates.right<=strip.right && graph.width>=20;
    }));
    assert.equal(await page.evaluate(()=>window.lockTrafficMock()),true);
    assert.deepEqual(errors,[]);
    assert.ok(result.unopened);
    assert.ok(result.sample.shown && result.sample.sameHeight);
    assert.equal(result.sample.url,"/api/vpn/traffic/events");
    assert.match(result.sample.rx,/1,5.*\/\u0441/);assert.match(result.sample.tx,/400.*\/\u0441/);
    assert.match(result.sample.rxTotal,/3.*\u041a\u0438\u0411/);assert.match(result.sample.txTotal,/800/);
    assert.ok(result.sample.allTotal.match(/3,8/) && result.sample.graphRatio>=.84);
    assert.equal(result.sample.line.split(" ").length,2);
    console.log("PASS: VPN strip draws both curves and session counters, closing its own SSE when locked");
  }finally{await browser.close();server.close()}
})().catch(error=>{console.error(error);server.close();process.exitCode=1});
