"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require(path.resolve(__dirname, "../../.venv/node_modules/playwright-core"));

(async () => {
  const browser = await chromium.launch({ channel: "msedge", headless: true, args: ["--disable-features=msEdgeSidebarV2"] });
  try {
    const context = await browser.newContext({viewport: {width:1920,height:1080}});
    const page = await context.newPage();
    const errors=[];
    page.on("pageerror", err => errors.push(err.message));
    await page.goto(process.env.QP_URL || "http://127.0.0.1:18487/");
    const config = "client\ndev tun\nremote 192.0.2.1 1194\nauth-user-pass\n<ca>\nfixture-ca\n</ca>\n";
    const request=async(url,data)=> {
      const r=await (data===undefined?context.request.get(url):context.request.post(url,{data,headers:{Origin:new URL(url).origin}}));
      assert.equal(r.status(),200,await r.text());return r.json();
    };
    const url = p => new URL(p,page.url()).href;
    await request(url("/api/unlock"),{password:"ui-fixture-only-password",create:true});
    const result=await request(url("/api/profiles"),{name:"Тестовый VPN",username:"profile-user",password:"fixture-stays-private",config});
    await page.reload();
    await page.locator("#profiles").getByRole("button",{name:"Изменить"}).click();
    const form=page.locator("#profileform");
    await form.getByRole("heading",{name:"Редактировать VPN"}).waitFor();
    assert.equal(await form.locator("[name=name]").inputValue(),"Тестовый VPN");
    assert.equal(await form.locator("[name=username]").inputValue(),"profile-user");
    assert.equal(await form.locator("[name=password]").inputValue(),"");
    assert.equal(await form.locator(".cert-options").count(),0);
    await form.locator("[name=name]").fill("Переименованный VPN");
    await form.getByRole("button",{name:"Сохранить профиль"}).click();
    await page.locator("#profiles").getByText("Переименованный VPN",{exact:true}).waitFor();
    const data=await request(url("/api/profiles/"+result.id+"/edit"));
    assert.deepEqual(data,{name:"Переименованный VPN",username:"profile-user",has_password:true});
    await page.locator("#profiles").getByRole("button",{name:"Изменить"}).click();
    await form.locator("[name=username]").fill("new-user");
    await form.getByRole("button",{name:"Сохранить профиль"}).click();
    await form.locator(".form-error").waitFor();
    assert.match(await form.locator(".form-error").innerText(),/введи пароль заново/);
    await form.locator("[name=password]").fill("new-fixture-password");
    await form.getByRole("button",{name:"Сохранить профиль"}).click();
    await form.waitFor({state:"hidden"});
    assert.equal((await request(url("/api/profiles/"+result.id+"/edit"))).username,"new-user");
    await page.locator("#addprofile").click();
    await form.getByRole("heading",{name:"Добавить VPN"}).waitFor();
    assert.equal(await form.locator("[name=name]").inputValue(),"");
    assert.equal(await form.locator("[name=username]").inputValue(),"");
    await page.locator("#profiledlg .close").click();
    for(let i=0;i<22;i++){
      await request(url("/api/profiles"),{name:"VPN "+i,username:"profile-user",password:"fixture-stays-private",config});
    }
    await page.locator("#profiles").getByText("VPN 21",{exact:true}).waitFor();
    const stability=await page.evaluate(async()=>{
      const profileList=document.getElementById("profiles");
      const snapshot=await fetch("/api/status").then(r=>r.json());
      const row=profileList.children[14];
      const focused=row.querySelector("button");
      profileList.scrollTop=profileList.scrollHeight;
      focused.focus({preventScroll:true});
      const scroll=profileList.scrollTop, height=row.getBoundingClientRect().height;
      const top=profileList.getBoundingClientRect().top;
      const stable=[];
      for(const state of ["connecting","otp","online","offline","connecting","online"]){
        // Test the exact render callback used by EventSource. No connection is made.
        window.renderStatus({...snapshot,vpn:{profile:snapshot.profiles[14].id,state}});
        if(state==="otp"&&document.getElementById("otpdlg").open)document.getElementById("otpdlg").close();
        focused.focus({preventScroll:true});
        const editing=row.querySelector(".actions button:nth-child(2)");
        const visible=[...row.querySelectorAll(".actions button")].filter(b=>!b.hidden);
        const anchored=Math.abs(visible.at(-1).getBoundingClientRect().right-row.querySelector(".actions").getBoundingClientRect().right)<1;
        stable.push(editing.hidden===(state!=="offline") && anchored &&
                    profileList.children[14]===row && profileList.scrollTop===scroll &&
                    row.getBoundingClientRect().height===height && profileList.getBoundingClientRect().top===top);
      }
      return {scroll,stable};
    });
    assert.ok(stability.scroll>0);
    assert.ok(stability.stable.every(Boolean),JSON.stringify(stability));
    console.log("PASS: scrolled profile list retains positions and elements across connection and OTP statuses");
    if(process.env.QP_EXPECT_INSTANCE){
      await page.locator("#portsbtn").click();
      await page.locator("#portsform button.primary").click();
      await page.locator("#port-command-block").waitFor();
      const command=await page.locator("#portable-command").textContent();
      assert.ok(command.includes(process.env.QP_EXPECT_INSTANCE));
      assert.ok(command.includes("quiet-port:compat-preview"));
      assert.ok(!command.includes("quiet-port-standalone"));
      console.log("PASS: the real Compose preview generates its own guarded port command");
    }
    if(process.env.QP_MANUAL_PREVIEW==="1"){
      await page.locator("#portsbtn").click();
      await page.locator("#portsform button.primary").click();
      await page.locator("#port-save-note").waitFor();
      assert.match(await page.locator("#port-save-note").innerText(),/Безопасная команда/);
      assert.equal(await page.locator("#port-command-block").isVisible(),false);
      assert.equal(await page.locator("#portable-command").textContent(),"");
      console.log("PASS: manually launched preview does not show a command targeting another container");
    }
    assert.deepEqual(errors,[]);
    console.log("PASS: edit dialog, hidden password, rename, validation, credential update and fresh create form");
  } finally { await browser.close(); }
})().catch(error => {console.error(error);process.exit(1);});
