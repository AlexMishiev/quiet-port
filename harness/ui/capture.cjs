/* Capture only the disposable preview: real UI, synthetic endpoints and credentials. */
const assert = require("node:assert/strict");
const {execFileSync} = require("node:child_process");
const fs = require("node:fs/promises");
const path = require("node:path");
const {chromium} = require("playwright-core");

const root = path.resolve(__dirname, "../..");
const frames = path.join(root, ".runtime", "docs-capture");
const screens = path.join(root, "docs", "screenshots");
const base = "http://127.0.0.1:18485";
const compose = ["compose", "-p", "quiet-port-preview", "-f", "harness/compose.yaml", "-f", "harness/preview.compose.yaml"];

function fixtureProfile(mode) {
  return execFileSync("docker", [...compose, "exec", "-T", "gateway", "python", "-c",
    "import sys,urllib.request; sys.stdout.buffer.write(urllib.request.urlopen('http://fixture:9090/profile/'+sys.argv[1],timeout=4).read())",
    mode], {cwd: root});
}

async function ready() {
  for (let i=0;i<40;i++) {
    const ping=await fetch(base+"/health").catch(()=>null);
    if (ping?.ok) return;
    await new Promise(done=>setTimeout(done,500));
  }
  throw new Error("Start the preview Compose project before recording");
}

function verifyFHD(bytes) {
  assert.deepEqual([bytes.readUInt32BE(16),bytes.readUInt32BE(20)],[1920,1080]);
}

async function readmeShot(page, name) {
  const previous=page.viewportSize();
  await page.setViewportSize({width:1920,height:1080});
  try {
    verifyFHD(await page.screenshot({path:path.join(screens,name+".png"),scale:"css",animations:"disabled"}));
  } finally {
    await page.setViewportSize(previous);
  }
}

async function frame(page, topic, index, caption) {
  await page.evaluate(text=>{
    const note=document.createElement("div");
    note.id="capture-caption"; note.setAttribute("popover","manual");
    note.textContent=text;
    Object.assign(note.style,{
      position:"fixed", inset:"auto 12px 8px", margin:"0 auto", maxWidth:"640px",
      boxSizing:"border-box", background:"#192f50", color:"#fff", border:"1px solid #a4bfe7",
      boxShadow:"0 4px 14px #23466a55", borderRadius:"12px", padding:"8px 12px",
      font:"600 15px/1.4 system-ui", textAlign:"center", pointerEvents:"none"
    });
    document.body.append(note); note.showPopover();
  },caption);
  try {
    const file=path.join(frames,topic,String(index).padStart(2,"0")+".png");
    verifyFHD(await page.screenshot({path:file,scale:"device",animations:"disabled"}));
  } finally {
    await page.evaluate(()=>document.querySelector("#capture-caption").remove());
  }
}

async function api(page, route, body) {
  const response=await page.request.post(base+route,{headers:{Origin:base},data:body});
  assert(response.ok(),route+" returned "+response.status());
  return response.json();
}

(async()=>{
  await ready();
  await fs.mkdir(screens,{recursive:true});
  for(const topic of ["vpn","ports"])await fs.mkdir(path.join(frames,topic),{recursive:true});
  const browser=await chromium.launch({channel:process.env.QUIET_PORT_BROWSER||"msedge",headless:true});
  try{
    const ctx=await browser.newContext({viewport:{width:1440,height:810},deviceScaleFactor:4/3,permissions:["clipboard-read","clipboard-write"]});
    const page=await ctx.newPage();page.setDefaultTimeout(14000);
    await page.goto(base);
    const status=await (await page.request.get(base+"/api/status")).json();
    assert.equal(status.initialized,false,"Use a fresh synthetic preview; never capture your working vault");
    await page.locator("#unlock input").fill("preview-only-master-key");
    await page.locator("#unlockbtn").click();
    await page.locator("#addprofile").waitFor();
    if(process.argv.includes("--verify-help")){
      for(const [width,expected] of [[320,16],[640,16],[800,20],[1280,24],[1920,24]]){
        await page.setViewportSize({width,height:760});
        const metrics=await page.evaluate(()=>({
          scroll:document.documentElement.scrollWidth, width:innerWidth,
          size:parseFloat(getComputedStyle(document.documentElement).fontSize)
        }));
        assert.equal(metrics.size,expected);
        assert(metrics.scroll<=metrics.width+1,"Page overflow at "+width);
        await page.locator("#portsbtn").click();
        const d=page.locator("#portsdlg");
        assert(await d.evaluate(e=>e.scrollWidth<=e.clientWidth+1),"Port modal overflow at "+width);
        await d.locator(".close").click();
      }
      const trigger=kind=>page.locator('[aria-controls="help-'+kind+'"]');
      const panel=kind=>page.locator('#help-'+kind);
      const picture=kind=>panel(kind).locator("img");
      async function source(kind,suffix){
        await picture(kind).waitFor();
        await page.waitForFunction(([kind,suffix])=>{
          const el=document.querySelector("#help-"+kind+" img");
          return el.complete&&el.naturalWidth===1920&&el.naturalHeight===1080&&new URL(el.currentSrc).pathname.endsWith(suffix);
        },[kind,suffix]);
        return picture(kind).getAttribute("src");
      }
      async function dimensions(kind, shouldScroll){
        const m=await panel(kind).evaluate(e=>{
          const b=e.getBoundingClientRect();
          return {w:e.clientWidth,sw:e.scrollWidth,h:e.clientHeight,sh:e.scrollHeight,
            top:b.top,bottom:b.bottom,left:b.left,right:b.right,W:innerWidth,H:innerHeight};
        });
        assert(m.top>=0&&m.left>=0&&m.bottom<=m.H+1&&m.right<=m.W+1);
        assert(m.sw<=m.w+1);
        assert.equal(m.sh>m.h+1,shouldScroll);
      }
      for(const kind of ["vpn","ports"]){
        await page.emulateMedia({reducedMotion:"no-preference"});
        await page.setViewportSize({width:1600,height:1000});
        await trigger(kind).hover();
        const firstURL=await source(kind,".gif");
        await dimensions(kind,false);
        const firstFrame=await picture(kind).screenshot();
        await new Promise(r=>setTimeout(r,2300));
        const secondFrame=await picture(kind).screenshot();
        assert(!firstFrame.equals(secondFrame),kind+" GIF is not advancing frames");
        await trigger(kind).press("Escape");
        await panel(kind).waitFor({state:"hidden"});
        await page.mouse.move(0,0);
        await trigger(kind).hover();
        assert.notEqual(await source(kind,".gif"),firstURL);
        const thumb=panel(kind).locator(".help-media");
        await thumb.hover();
        assert.equal(await thumb.locator("span").evaluate(e=>getComputedStyle(e).opacity),"1");
        assert.equal(await thumb.locator("span").textContent(),"Нажми на меня");
        const thumbWidth=(await thumb.boundingBox()).width;
        if(kind==="vpn")await thumb.click();else await thumb.press("Enter");
        const modal=page.locator("#help-preview-dialog[open]");
        await modal.waitFor();
        await page.waitForFunction(()=>{
          const e=document.querySelector("#help-preview-image");
          return e.complete&&e.naturalWidth===1920&&e.naturalHeight===1080;
        });
        assert((await modal.locator("img").boundingBox()).width>thumbWidth);
        await page.keyboard.press("Escape");
        await modal.waitFor({state:"hidden"});
        await trigger(kind).press("Escape");
        await page.mouse.move(0,0);

        await page.emulateMedia({reducedMotion:"reduce"});
        await trigger(kind).hover();
        await source(kind,".png");
        await panel(kind).locator(".help-play").click();
        await source(kind,".gif");
        await trigger(kind).press("Escape");
        await page.mouse.move(0,0);
      }
      await page.setViewportSize({width:360,height:360});
      await trigger("ports").hover();
      await source("ports",".png");
      await dimensions("ports",true);
      console.log("PASS: both Full HD GIFs animate and restart, explicit reduced-motion play, viewport-aware scroll, click/Enter opens larger modal");
      return;
    }

    await frame(page,"vpn",1,"1. Нажми «＋ Профиль» в блоке подключений VPN.");
    const conf=fixtureProfile("mfa");
    await page.locator("#addprofile").click();
    await page.locator("#profileform [name=name]").fill("Офисный VPN");
    await page.locator("#ovpn-file").setInputFiles({name:"office-demo.ovpn",mimeType:"text/plain",buffer:conf});
    await page.locator("#profileform [name=username]").fill("fixture-user");
    await page.locator("#profileform [name=password]").fill("fixture-password");
    await readmeShot(page,"add-vpn");
    await frame(page,"vpn",2,"2. Загрузи .ovpn. Логин и пароль нужны только для профилей с учёткой.");
    await page.locator("#profileform .primary").click();
    const connect=page.getByRole("button",{name:"Подключить",exact:true});
    await connect.waitFor();
    await frame(page,"vpn",3,"3. Профиль сохранён. Нажми «Подключить».");
    await connect.click();
    await page.locator("#otpdlg[open]").waitFor();
    await frame(page,"vpn",4,"4. Если сервер запросил 2FA, введи или вставь шесть цифр.");
    for(const [i,digit] of [..."123456"].entries())await page.locator("#otp-grid input").nth(i).fill(digit);
    await page.locator("#otpform .primary").click();
    await page.locator('#vpnstatus[data-state="online"]').waitFor();
    await frame(page,"vpn",5,"5. Зелёный статус означает, что VPN подключён.");

    const state=await (await page.request.get(base+"/api/status")).json();
    const vpn=state.profiles[0].id;
    const rdp={label:"Удалённый рабочий стол",protocol:"tcp",port:13389,target:"10.212.241.1",target_port:3389,route:vpn,enabled:true};
    await page.locator("#addrule").click();
    await page.locator("#ruleform [name=label]").fill(rdp.label);
    await page.locator("#ruleform [name=target]").fill(rdp.target);
    for(const field of ["route","port"])await page.locator("#ruleform select[name="+field+"]").evaluate((e,v)=>{
      e.value=String(v);e.dispatchEvent(new Event("change",{bubbles:true}));
    },rdp[field]);
    await readmeShot(page,"add-rule");
    await frame(page,"ports",1,"1. В правиле выбери маршрут, локальный порт и адрес назначения.");
    await page.locator("#ruleform .primary").click();
    await page.getByText(rdp.label,{exact:true}).waitFor();
    await api(page,"/api/rules",{...rdp,label:"Веб-сервис напрямую",port:14443,target:"192.0.2.20",target_port:443,route:"direct"});
    await api(page,"/api/profiles",{name:"Резервный VPN",config:fixtureProfile("cert").toString("utf8")});
    await page.getByText("Резервный VPN",{exact:true}).waitFor();

    await page.setViewportSize({width:1920,height:1080});
    verifyFHD(await page.screenshot({path:path.join(screens,"dashboard.png"),scale:"css",animations:"disabled"}));
    await page.setViewportSize({width:1440,height:810});
    await frame(page,"ports",2,"2. К существующим портам можно добавить другой в «Настройке портов».");
    await page.locator("#portsbtn").click();
    const panel=page.locator("#port-command-block");
    assert.equal(await panel.isVisible(),false);
    await page.locator("#port-entry").fill("14543");
    await page.locator("#port-add").click();
    assert.equal(await panel.isVisible(),false);
    await page.locator("#portsform .primary").scrollIntoViewIfNeeded();
    await frame(page,"ports",3,"3. Добавь порт и IP привязки. Затем нажми «Сохранить список».");
    await page.locator("#portsform .primary").click();
    await panel.waitFor();
    await page.locator("#portable-details summary").click();
    await page.locator("#copy-port-command").scrollIntoViewIfNeeded();
    const command=await page.locator("#portable-command").textContent();
    assert(command.includes("14543=127.0.0.1"));
    await page.locator("#copy-port-command").click();
    assert.equal((await page.evaluate(()=>navigator.clipboard.readText())).replace(/\r\n/g,"\n"),command);
    await frame(page,"ports",4,"4. Теперь видна команда PowerShell. Скопируй её, чтобы применить список.");
    await page.setViewportSize({width:1920,height:1080});
    await page.locator("#portable-details").evaluate(e=>e.open=false);
    await page.locator("#portsdlg").evaluate(e=>e.scrollTop=0);
    await page.locator("#copy-port-command").evaluate(e=>e.blur());
    await page.waitForFunction(()=>document.querySelector("#copy-port-command").textContent==="Копировать");
    verifyFHD(await page.screenshot({path:path.join(screens,"ports.png"),scale:"css",animations:"disabled"}));
    await page.locator("#portsdlg .close").click();
    await page.locator("#exportbtn").click();
    const exportDialog=page.locator("#exportdlg[open]");
    await exportDialog.waitFor();
    assert.equal(await exportDialog.locator('input[name="password"]').inputValue(),"");
    await readmeShot(page,"export");
    await exportDialog.locator(".close").click();

    await page.locator("#lock").click();
    await page.locator("#unlockbtn").waitFor();
    const locked=await (await page.request.get(base+"/api/status")).json();
    assert.equal(locked.initialized,true);
    assert.equal(locked.unlocked,false);
    assert.equal(await page.locator('#unlock input[name="password"]').inputValue(),"");
    await readmeShot(page,"unlock");
    console.log("PASS: real preview VPN, RDP rule, saved command, archive and unlock screens; 6 Full HD screenshots");
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
