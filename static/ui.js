"use strict";
const $=id=>document.getElementById(id);
let current={}, editing=null, stream=null, draftPorts=[], draftBindings={};
const messages={offline:"VPN отключён",connecting:"Подключение…",online:"VPN подключён",otp:"Ожидается одноразовый код",auth_failed:"VPN отклонил логин, пароль или код",unsupported:"Этот способ входа не поддерживается. Нужен профиль OpenVPN с обычным входом или шестизначным кодом.",error:"VPN не подключился. Проверь доступность сервера и совместимость профиля."};
function el(tag,text,cls){const x=document.createElement(tag);if(text)x.textContent=text;if(cls)x.className=cls;return x}
function button(text,fn){const b=el("button",text,"quiet");b.type="button";b.onclick=()=>guard(fn);return b}
function msg(text){$("notice").textContent=text;$("notice").hidden=!text}
async function fetchJson(path,body){const r=await fetch(path,body===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});const j=await r.json();if(!r.ok)throw Error(typeof j.detail==="string"?j.detail:"Запрос не выполнен");return j}
async function guard(fn,form){try{if(form){const prev=form.querySelector(".form-error");if(prev)prev.remove()}msg("");await fn()}catch(e){if(form){form.insertBefore(el("p",e.message,"form-error"),form.lastElementChild)}else msg(e.message)}}
function action(path){return async()=>{await fetchJson(path,{});if(path==="/api/lock")connectEvents()}}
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
    if(available.includes(Number(preferred)))local.value=preferred;
    else if(rule&&Number(preferred)===rule.port){local.append(new Option(preferred+" (не опубликован)",preferred));local.value=preferred}
    else if(available.includes(13389))local.value=13389;
    selects.get(local)?.sync();
    return available.length;
  }
  pr.value=rule?.protocol??"tcp";
  const count=availablePorts(rule?.port);
  if(!rule&&!count){pr.value=pr.value==="tcp"?"udp":"tcp";availablePorts()}
  pr.onchange=()=>availablePorts(local.value);
  f.elements.route.replaceChildren(new Option("Напрямую","direct"),...current.profiles.map(p=>new Option(p.name,p.id)));
  if(rule){for(const k of ["label","route","target","target_port"])f.elements[k].value=rule[k];f.elements.enabled.checked=rule.enabled}
  for(const select of f.querySelectorAll("select"))selects.get(select)?.sync();
  openDlg("ruledlg");
}
function renderStatus(next){
    current=next;
    $("locked").hidden=current.unlocked;$("workspace").hidden=!current.unlocked;$("lock").hidden=!current.unlocked;
    $("exportbtn").hidden=!current.unlocked;
    $("portsbtn").hidden=!current.unlocked;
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
    list("rules",JSON.stringify([current.rules,current.profiles,current.port_bindings,v]),()=>current.rules.map(r=>{
      const route=r.route==="direct"?"напрямую":current.profiles.find(p=>p.id===r.route)?.name??"VPN";
      const status=!current.ports.includes(r.port)?"порт не опубликован":!r.enabled?"выключено":r.route==="direct"||v.profile===r.route&&v.state==="online"?"включено":"ждёт VPN";
      return row(r.label,(r.protocol??"tcp").toUpperCase()+" · "+(current.port_bindings?.[r.port]??"127.0.0.1")+":"+r.port+" → "+r.target+":"+r.target_port+" · "+route+" · "+status,[button("Изменить",async()=>showRule(r)),button("Удалить",async()=>{if(confirm("Удалить правило?"))await action("/api/rules/"+r.id+"/delete")()})]);
    }),"Добавь правило. Например, локальный 13389 → Windows-ВМ:3389.");
    if(v.state==="otp"&&renderStatus.previous!==v.state&&!$("profiledlg").open&&!$("ruledlg").open){$("otpform").reset();openDlg("otpdlg")}
    if(v.state!=="otp"&&$("otpdlg").open)$("otpdlg").close();
    renderStatus.previous=v.state;
    if($("portsdlg").open)renderPortInfo();
}

function connectEvents(){
  stream?.close();
  const incoming=new EventSource("/api/events");
  stream=incoming;
  incoming.addEventListener("status",e=>{
    if(stream!==incoming)return;
    try{renderStatus(JSON.parse(e.data))}
    catch(err){msg(err.message)}
  });
  incoming.onopen=()=>{if($("notice").textContent==="Связь потеряна, подключаемся заново…")msg("")};
  incoming.onerror=()=>{if(stream===incoming)msg("Связь потеряна, подключаемся заново…")};
}
function submit(id,fn){const f=$(id);f.onsubmit=e=>{e.preventDefault();const b=f.querySelector(".primary");b.disabled=true;guard(()=>fn(f),f).finally(()=>b.disabled=false)}}
submit("unlock",async f=>{await fetchJson("/api/unlock",{password:f.elements.password.value,create:!current.initialized});f.reset();connectEvents()});
submit("profileform",async f=>{
  const config=profileDrop.value;
  if(!config||new TextEncoder().encode(config).length>196608)throw Error("Вставь профиль или выбери .ovpn до 192 КБ");
  await fetchJson("/api/profiles",{name:f.elements.name.value.trim(),username:f.elements.username.value,password:f.elements.password.value,config});
  profileDrop.reset();$("profiledlg").close();
});
submit("ruleform",async f=>{const e=f.elements;if(!e.port.value)throw Error("Выбери опубликованный локальный порт");await fetchJson("/api/rules"+(editing?"/"+editing:""),{label:e.label.value.trim(),route:e.route.value,protocol:e.protocol.value,port:Number(e.port.value),target:e.target.value.trim(),target_port:Number(e.target_port.value),enabled:e.enabled.checked});$("ruledlg").close()});
submit("otpform",async f=>{const code=otpInputs.map(x=>x.value).join("");f.reset();await fetchJson("/api/vpn/otp",{code});$("otpdlg").close()});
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
  $("restoredlg").close();connectEvents();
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
const selects=new Map();
function stylizeSelect(select,index){
  if(typeof HTMLElement.prototype.showPopover!=="function")return;
  const wrap=el("div","","select-mirror"), trigger=el("button","","select-trigger"), label=el("span"), chevron=el("span","⌄","chevron");
  const menu=el("div","","select-menu");
  menu.id="select-menu-"+index;menu.setAttribute("popover","manual");menu.setAttribute("role","listbox");
  const name=select.closest("label").firstChild.textContent.trim();
  trigger.type="button";trigger.setAttribute("aria-haspopup","listbox");trigger.setAttribute("aria-expanded","false");trigger.setAttribute("aria-controls",menu.id);
  menu.setAttribute("aria-label",name);chevron.setAttribute("aria-hidden","true");
  trigger.append(label,chevron);wrap.append(trigger,menu);select.after(wrap);
  select.hidden=true;select.tabIndex=-1;select.required=false;
  function sync(){
    label.textContent=select.selectedOptions[0]?.textContent??"Выбери";
    trigger.setAttribute("aria-label",name+": "+label.textContent);
    menu.replaceChildren(...Array.from(select.options).map(option=>{
      const choice=el("button",option.textContent);choice.type="button";
      choice.setAttribute("role","option");choice.setAttribute("aria-selected",String(option.selected));
      choice.tabIndex=-1;choice.disabled=option.disabled;
      choice.onclick=()=>{select.value=option.value;select.dispatchEvent(new Event("change",{bubbles:true}));sync();close(true)};
      return choice;
    }));
  }
  const opened=()=>menu.matches(":popover-open");
  function focusChoice(node){
    if(!node)return;
    node.focus({preventScroll:true});
    const top=node.offsetTop, bottom=top+node.offsetHeight;
    if(top<menu.scrollTop)menu.scrollTop=top;
    else if(bottom>menu.scrollTop+menu.clientHeight)menu.scrollTop=bottom-menu.clientHeight;
  }
  function position(){
    if(!opened())return;
    const r=trigger.getBoundingClientRect(), margin=8, gap=5;
    const below=innerHeight-r.bottom-gap-margin, above=r.top-gap-margin;
    const up=below<Math.min(menu.scrollHeight,220)&&above>below;
    const height=Math.min(240,Math.max(28,up?above:below));
    const width=Math.min(Math.max(r.width,95),innerWidth-2*margin);
    menu.style.width=width+"px";
    menu.style.left=Math.min(Math.max(margin,r.left),innerWidth-width-margin)+"px";
    menu.style.maxHeight=height+"px";
    menu.style.top=up?Math.max(margin,r.top-gap-menu.offsetHeight)+"px":r.bottom+gap+"px";
  }
  function close(focus=false){
    if(opened())menu.hidePopover();
    trigger.setAttribute("aria-expanded","false");
    if(focus)trigger.focus({preventScroll:true});
  }
  function open(){
    for(const other of selects.values())if(other.close!==close)other.close();
    sync();
    menu.showPopover();
    position();
    trigger.setAttribute("aria-expanded","true");
    focusChoice(menu.querySelector('[aria-selected="true"]:not(:disabled)')??menu.querySelector("button:not(:disabled)"));
  }
  trigger.onclick=()=>opened()?close(true):open();
  trigger.addEventListener("keydown",e=>{if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();open()}});
  wrap.addEventListener("keydown",e=>{
    if(!opened())return;
    if(e.key==="Escape"){e.preventDefault();e.stopPropagation();close(true);return}
    if(e.key==="Tab"){close();return}
    const choices=Array.from(menu.querySelectorAll("button:not(:disabled)"));
    if(!choices.length)return;
    let n=choices.indexOf(document.activeElement);
    if(e.key==="ArrowDown")n=(n+1)%choices.length;
    else if(e.key==="ArrowUp")n=(n-1+choices.length)%choices.length;
    else if(e.key==="Home")n=0;
    else if(e.key==="End")n=choices.length-1;
    else return;
    e.preventDefault();focusChoice(choices[n]);
  });
  document.addEventListener("pointerdown",e=>{if(!wrap.contains(e.target))close()});
  window.addEventListener("resize",position);
  select.closest("dialog")?.addEventListener("scroll",position,{passive:true});
  select.closest("dialog")?.addEventListener("close",()=>close());
  select.addEventListener("change",sync);
  new MutationObserver(sync).observe(select,{childList:true,subtree:true});
  selects.set(select,{sync,close});sync();
}
Array.from(document.querySelectorAll("#ruleform select")).forEach(stylizeSelect);

function renderPortInfo(){
  $("project-location").hidden=!current.project_dir;
  $("project-dir").textContent=current.project_dir??"";
  const p=current.ports??[], desired=current.desired_ports??p;
  const pending=JSON.stringify(p)!==JSON.stringify(desired)||desired.some(port=>(current.desired_bindings?.[port]??"127.0.0.1")!==(current.port_bindings?.[port]??"127.0.0.1"));
  $("port-apply-command").hidden=!!current.standalone;
  $("portable-command").hidden=!current.standalone_apply;
  $("copy-port-command").hidden=!current.standalone_apply;
  $("portable-command").value=current.standalone_apply??"";
  $("port-command-hint").textContent=current.standalone
    ?current.standalone_apply?"После сохранения выполни команду в PowerShell из любой папки:":"Команда недоступна: сначала сохрани настройки портов."
    :"В каталоге проекта выполни:";
  $("port-apply-command").textContent=current.ports_configured
    ?"docker compose up -d --no-build":"docker compose -f compose.yaml -f .runtime/ports.compose.yaml up -d --no-build";
  $("port-info").textContent="Опубликовано сейчас: "+(p.join(", ")||"нет")+
    (pending?". Новый список сохранён и ждёт пересоздания.":".")+
    (current.port_settings_error?" Файл настроек портов не читается.":"");
}
function renderDraft(){
  $("port-chips").replaceChildren(...draftPorts.map(p=>{
    const chip=el("span","","port-chip");
    const address=draftBindings[p]??"127.0.0.1";
    const edit=el("button",address==="127.0.0.1"?String(p):p+" · "+address);
    edit.type="button";edit.setAttribute("aria-label","Изменить привязку порта "+p);
    edit.onclick=()=>{$("port-entry").value=p;$("port-bind").value=address;$("port-bind").focus()};
    const remove=el("button","×");remove.type="button";remove.setAttribute("aria-label","Убрать порт "+p);
    remove.onclick=()=>{draftPorts=draftPorts.filter(x=>x!==p);delete draftBindings[p];renderDraft()};
    chip.append(edit,remove);return chip;
  }));
  if(!draftPorts.length)$("port-chips").append(el("span","Нет опубликованных портов для правил","help"));
  const expansion=draftPorts.some(p=>draftBindings[p]!=="127.0.0.1"&&draftBindings[p]!==current.desired_bindings?.[p]);
  $("public-warning").hidden=!expansion;
  if(!expansion)$("confirm-external").checked=false;
  renderPortInfo();
}
function addPort(){
  const input=$("port-entry"), port=Number(input.value), addr=$("port-bind").value.trim();
  if(!Number.isInteger(port)||port<1024||port>65535||[8080,18480].includes(port))throw Error("Укажи порт 1024–65535, кроме 8080 и 18480");
  const octets=addr.split(".");
  if(octets.length!==4||octets.some(x=>! /^(0|[1-9][0-9]{0,2})$/.test(x)||Number(x)>255))throw Error("Укажи IPv4: например, 127.0.0.1 или IPv4 интерфейса Windows. CIDR не поддерживается");
  if(addr!=="0.0.0.0"&&addr!=="127.0.0.1"&&(Number(octets[0])===127||Number(octets[0])>=224))throw Error("Этот IPv4 нельзя использовать для привязки");
  if(!draftPorts.includes(port)){
    if(draftPorts.length>=64)throw Error("Можно указать до 64 портов");
    draftPorts.push(port);draftPorts.sort((a,b)=>a-b);
  }
  draftBindings[port]=addr;$("confirm-external").checked=false;
  input.value="";$("port-bind").value="127.0.0.1";renderDraft();input.focus();
}
$("portsbtn").onclick=()=>{
  draftPorts=[...(current.desired_ports??current.ports??[])];
  draftBindings=Object.fromEntries(draftPorts.map(p=>[p,current.desired_bindings?.[p]??"127.0.0.1"]));
  $("portsform").reset();renderDraft();openDlg("portsdlg");
};
$("copy-port-command").onclick=()=>guard(async()=>{
  await navigator.clipboard.writeText($("portable-command").value);
  const button=$("copy-port-command");
  button.textContent="Скопировано";
  setTimeout(()=>{button.textContent="Копировать команду"},1800);
},$("portsform"));
$("port-add").onclick=()=>guard(async()=>addPort(),$("portsform"));
for(const id of ["port-entry","port-bind"])$(id).addEventListener("keydown",e=>{if(e.key==="Enter"){e.preventDefault();guard(async()=>addPort(),$("portsform"))}});
submit("portsform",async()=>{
  await fetchJson("/api/ports",{ports:draftPorts,bindings:draftBindings,confirm_external:$("confirm-external").checked});
});
connectEvents();
