"use strict";
const $=id=>document.getElementById(id);
let current={}, editing=null, busy=false;
const messages={offline:"VPN отключён",connecting:"Подключение…",online:"VPN подключён",otp:"Ожидается одноразовый код",auth_failed:"VPN отклонил логин, пароль или код",unsupported:"Этот способ входа не поддерживается. Нужен профиль OpenVPN с обычным входом или шестизначным кодом.",error:"VPN не подключился. Проверь доступность сервера и совместимость профиля."};
function el(tag,text,cls){const x=document.createElement(tag);if(text)x.textContent=text;if(cls)x.className=cls;return x}
function button(text,fn){const b=el("button",text,"quiet");b.type="button";b.onclick=()=>guard(fn);return b}
function msg(text){$("notice").textContent=text;$("notice").hidden=!text}
async function fetchJson(path,body){const r=await fetch(path,body===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});const j=await r.json();if(!r.ok)throw Error(typeof j.detail==="string"?j.detail:"Запрос не выполнен");return j}
async function guard(fn,form){try{if(form){const prev=form.querySelector(".form-error");if(prev)prev.remove()}msg("");await fn()}catch(e){if(form){form.insertBefore(el("p",e.message,"form-error"),form.lastElementChild)}else msg(e.message)}}
function action(path){return async()=>{await fetchJson(path,{});await refresh()}}
function openDlg(id){const d=$(id);const error=d.querySelector(".form-error");if(error)error.remove();if(!d.open)d.showModal()}
function row(title,sub,actions){const r=el("div","","row"), left=el("div"), right=el("div","","actions");left.append(el("strong",title),el("small",sub));right.append(...actions);r.append(left,right);return r}
const listKeys={};
function list(where,key,items,empty){
  const target=$(where);
  if(listKeys[where]===key)return;
  listKeys[where]=key;
  const offset=target.scrollTop, entries=items();
  target.replaceChildren(...(entries.length?entries:[el("p",empty,"empty")]));
  target.scrollTop=offset;
}
function showRule(rule){
  editing=rule?.id??null;
  const f=$("ruleform");f.reset();$("ruletitle").textContent=rule?"Изменить правило":"Правило проброса";
  const pr=f.elements.protocol, local=f.elements.port;
  function availablePorts(preferred){
    const used=new Set(current.rules.filter(r=>r.id!==editing&&(r.protocol??"tcp")===pr.value).map(r=>r.port));
    const available=current.ports.filter(p=>!used.has(p));
    local.replaceChildren(...(available.length?available.map(p=>new Option(p,p)):[new Option("Нет свободных портов","")]));
    local.required=true;
    if(available.includes(Number(preferred)))local.value=preferred;
    else if(available.includes(13389))local.value=13389;
    return available.length;
  }
  pr.value=rule?.protocol??"tcp";
  const count=availablePorts(rule?.port);
  if(!rule&&!count){pr.value=pr.value==="tcp"?"udp":"tcp";availablePorts()}
  pr.onchange=()=>availablePorts(local.value);
  f.elements.route.replaceChildren(new Option("Напрямую","direct"),...current.profiles.map(p=>new Option(p.name,p.id)));
  if(rule){for(const k of ["label","route","target","target_port"])f.elements[k].value=rule[k];f.elements.enabled.checked=rule.enabled}
  openDlg("ruledlg");
}
async function refresh(){
  if(busy)return;busy=true;
  try{
    current=await fetchJson("/api/status");
    $("locked").hidden=current.unlocked;$("workspace").hidden=!current.unlocked;$("lock").hidden=!current.unlocked;
    $("exportbtn").hidden=!current.unlocked;
    $("restorebtn").hidden=current.unlocked||current.initialized;
    if(!current.unlocked){for(const d of document.querySelectorAll("dialog[open]"))if(d.id!=="restoredlg"||current.initialized)d.close();
      $("locktitle").textContent=current.initialized?"Разблокировать шлюз":"Создать хранилище";
      $("locktext").textContent=current.initialized?"Мастер-пароль нужен один раз после запуска или блокировки.":"Придумай мастер-пароль (от 12 символов). Он защищает профили и пароли VPN.";
      $("unlockbtn").textContent=current.initialized?"Разблокировать":"Создать";return;
    }
    const v=current.vpn, prof=current.profiles.find(p=>p.id===v.profile);
    $("vpnstatus").dataset.state=v.state;
    $("vpnstatus").textContent=(prof?prof.name+" · ":"")+(messages[v.state]??v.state);
    list("profiles",JSON.stringify([current.profiles,v]),()=>current.profiles.map(p=>{
      const active=v.profile===p.id&&!["offline","error","unsupported","auth_failed"].includes(v.state);
      const items=active?[button("Отключить",action("/api/vpn/disconnect"))]:[button("Подключить",action("/api/profiles/"+p.id+"/connect"))];
      if(active&&v.state==="otp")items.push(button("Ввести код",async()=>openDlg("otpdlg")));
      if(!active)items.push(button("Удалить",async()=>{if(confirm("Удалить профиль?"))await action("/api/profiles/"+p.id+"/delete")()}));
      return row(p.name,active?messages[v.state]:"OpenVPN",items);
    }),"Пока нет VPN. Прямые правила можно настроить и без него.");
    list("rules",JSON.stringify([current.rules,current.profiles,v]),()=>current.rules.map(r=>{
      const route=r.route==="direct"?"напрямую":current.profiles.find(p=>p.id===r.route)?.name??"VPN";
      const status=!r.enabled?"выключено":r.route==="direct"||v.profile===r.route&&v.state==="online"?"включено":"ждёт VPN";
      return row(r.label,(r.protocol??"tcp").toUpperCase()+" · 127.0.0.1:"+r.port+" → "+r.target+":"+r.target_port+" · "+route+" · "+status,[button("Изменить",async()=>showRule(r)),button("Удалить",async()=>{if(confirm("Удалить правило?"))await action("/api/rules/"+r.id+"/delete")()})]);
    }),"Добавь правило. Например, локальный 13389 → Windows-ВМ:3389.");
    if(v.state==="otp"&&refresh.previous!==v.state&&!$("profiledlg").open&&!$("ruledlg").open){$("otpform").reset();openDlg("otpdlg")}
    if(v.state!=="otp"&&$("otpdlg").open)$("otpdlg").close();
    refresh.previous=v.state;
  }finally{busy=false}
}
function submit(id,fn){const f=$(id);f.onsubmit=e=>{e.preventDefault();const b=f.querySelector(".primary");b.disabled=true;guard(()=>fn(f),f).finally(()=>b.disabled=false)}}
submit("unlock",async f=>{await fetchJson("/api/unlock",{password:f.elements.password.value,create:!current.initialized});f.reset();await refresh()});
submit("profileform",async f=>{
  const config=profileDrop.value;
  if(!config||new TextEncoder().encode(config).length>196608)throw Error("Вставь профиль или выбери .ovpn до 192 КБ");
  await fetchJson("/api/profiles",{name:f.elements.name.value.trim(),username:f.elements.username.value,password:f.elements.password.value,config});
  profileDrop.reset();$("profiledlg").close();await refresh();
});
submit("ruleform",async f=>{const e=f.elements;await fetchJson("/api/rules"+(editing?"/"+editing:""),{label:e.label.value.trim(),route:e.route.value,protocol:e.protocol.value,port:Number(e.port.value),target:e.target.value.trim(),target_port:Number(e.target_port.value),enabled:e.enabled.checked});$("ruledlg").close();await refresh()});
submit("otpform",async f=>{const code=otpInputs.map(x=>x.value).join("");f.reset();await fetchJson("/api/vpn/otp",{code});$("otpdlg").close();await refresh()});
$("lock").onclick=()=>guard(action("/api/lock"));$("addprofile").onclick=()=>{$("profileform").reset();profileDrop.reset();openDlg("profiledlg");$("ovpn-drop").focus()};$("addrule").onclick=()=>showRule(null);
for(const b of document.querySelectorAll(".close"))b.onclick=()=>{const d=b.closest("dialog");d.querySelector("form").reset();d.close()};
for(const d of document.querySelectorAll("dialog"))d.addEventListener("close",()=>d.querySelector("form").reset());
function setupDrop(key,dialog,extension,maxBytes,acceptText=false){
  const zone=$(key+"-drop"), picker=$(key+"-file"), selected=$(key+"-selection"), modal=$(dialog);
  const state={value:null, reset(){
    this.value=null;picker.value="";selected.hidden=true;selected.textContent="";
  }};
  const notify=text=>{selected.hidden=false;selected.textContent=text};
  const fail=text=>{state.reset();notify(text)};
  const label=(name,text)=>{state.value=text;notify(name)};
  async function choose(file){
    if(!file||!file.name.toLowerCase().endsWith(extension)||file.size===0||file.size>maxBytes){
      fail("Выбери непустой "+extension+" допустимого размера");return;
    }
    try{label(file.name,acceptText?await file.text():file)}catch{fail("Не удалось прочитать файл")}
  }
  function paste(e){
    if(e.target.matches("input:not([type=file]),textarea"))return;
    const clip=e.clipboardData, file=clip?.files?.[0], raw=clip?.getData("text/plain");
    if(file){e.preventDefault();void choose(file);return}
    if(!raw)return;
    e.preventDefault();
    if(!acceptText){fail("Вставь ZIP как файл или выбери его вручную");return}
    if(!raw.trim()||new TextEncoder().encode(raw).length>maxBytes){fail("Текст пустой или слишком большой");return}
    picker.value="";label("Текст профиля из буфера",raw);
  }
  picker.onchange=()=>{if(picker.files[0])void choose(picker.files[0])};
  zone.onclick=()=>picker.click();
  modal.addEventListener("paste",paste);
  modal.addEventListener("close",()=>state.reset());
  for(const type of ["dragenter","dragover","dragleave","drop"]){
    zone.addEventListener(type,e=>{
      e.preventDefault();zone.classList.toggle("drag",type==="dragenter"||type==="dragover");
      if(type==="drop"&&e.dataTransfer?.files?.length)void choose(e.dataTransfer.files[0]);
    });
  }
  return state;
}
const profileDrop=setupDrop("ovpn","profiledlg",".ovpn",196608,true);
const backupDrop=setupDrop("backup","restoredlg",".zip",6*1024*1024+4096);
const otpInputs=Array.from($("otp-grid").querySelectorAll("input"));
function fillOtp(text,index){
  const digits=text.replace(/[^0-9]/g,"");
  if(!digits){otpInputs[index].value="";return}
  const all=digits.length>=6, begin=all?0:index, subset=digits.slice(0,6-begin);
  for(let i=0;i<subset.length;i++)otpInputs[begin+i].value=subset[i];
  const next=otpInputs[Math.min(begin+subset.length,5)];next.focus();next.select();
}
otpInputs.forEach((input,i)=>{
  input.addEventListener("focus",()=>input.select());
  input.addEventListener("input",()=>fillOtp(input.value,i));
  input.addEventListener("paste",e=>{e.preventDefault();fillOtp(e.clipboardData.getData("text/plain"),i)});
  input.addEventListener("keydown",e=>{
    const n=e.key==="ArrowLeft"||e.key==="Backspace"&&!input.value?i-1:e.key==="ArrowRight"?i+1:i;
    if(n!==i&&otpInputs[n]){
      e.preventDefault();
      if(e.key==="Backspace")otpInputs[n].value="";
      otpInputs[n].focus();
    }
  });
});
$("exportbtn").onclick=()=>openDlg("exportdlg");
$("restorebtn").onclick=()=>{openDlg("restoredlg");$("backup-drop").focus()};
submit("exportform",async f=>{
  const r=await fetch("/api/export",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:f.elements.password.value})});
  if(!r.ok)throw Error((await r.json()).detail??"Экспорт не выполнен");
  const url=URL.createObjectURL(await r.blob()), a=el("a");
  a.href=url;a.download=r.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1]??"quiet-port-backup.zip";
  document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
  $("exportdlg").close();
});
function asBase64(file){
  return new Promise((resolve,reject)=>{
    const reader=new FileReader();
    reader.onload=()=>resolve(String(reader.result).split(",",2)[1]);
    reader.onerror=()=>reject(Error("Не удалось прочитать ZIP"));
    reader.readAsDataURL(file);
  });
}
submit("restoreform",async f=>{
  const archive=backupDrop.value;
  if(!archive||archive.size>6*1024*1024+4096)throw Error("Выбери ZIP «Тихого порта» до 6 МБ");
  await fetchJson("/api/import",{archive:await asBase64(archive),password:f.elements.password.value});
  $("restoredlg").close();await refresh();
});
for(const b of document.querySelectorAll(".help-icon")){
  const anchor=b.closest(".help-anchor");
  b.onclick=()=>{
    const open=!anchor.classList.contains("open");
    anchor.classList.toggle("open",open);anchor.classList.toggle("closed",!open);
    b.setAttribute("aria-expanded",String(open));
  };
  b.addEventListener("keydown",e=>{
    if(e.key==="Escape"){anchor.classList.remove("open");anchor.classList.add("closed");b.setAttribute("aria-expanded","false")}
  });
  anchor.addEventListener("mouseleave",()=>{if(!anchor.classList.contains("open"))anchor.classList.remove("closed")});
  b.addEventListener("blur",()=>{anchor.classList.remove("open","closed");b.setAttribute("aria-expanded","false")});
}
refresh().catch(e=>msg(e.message));setInterval(()=>{if(!document.hidden)refresh().catch(()=>{})},1500);
