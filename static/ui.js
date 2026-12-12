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
function list(where,items,empty){$(where).replaceChildren(...(items.length?items:[el("p",empty,"empty")]))}
function showRule(rule){
  editing=rule?.id??null;
  const f=$("ruleform");f.reset();$("ruletitle").textContent=rule?"Изменить правило":"Правило проброса";
  const used=new Set(current.rules.filter(r=>r.id!==editing).map(r=>r.port));
  f.elements.port.replaceChildren(...current.ports.filter(p=>!used.has(p)).map(p=>new Option(p,p)));
  if(!f.elements.port.options.length){msg("Все локальные порты уже назначены");return}
  f.elements.route.replaceChildren(new Option("Напрямую","direct"),...current.profiles.map(p=>new Option(p.name,p.id)));
  if(rule){for(const k of ["label","port","route","target","target_port"])f.elements[k].value=rule[k];f.elements.enabled.checked=rule.enabled}
  else if(f.elements.port.querySelector('option[value="13389"]'))f.elements.port.value="13389";
  openDlg("ruledlg");
}
async function refresh(){
  if(busy)return;busy=true;
  try{
    current=await fetchJson("/api/status");
    $("locked").hidden=current.unlocked;$("workspace").hidden=!current.unlocked;$("lock").hidden=!current.unlocked;
    if(!current.unlocked){for(const d of document.querySelectorAll("dialog[open]"))d.close();
      $("locktitle").textContent=current.initialized?"Разблокировать шлюз":"Создать хранилище";
      $("locktext").textContent=current.initialized?"Мастер-пароль нужен один раз после запуска или блокировки.":"Придумай мастер-пароль (от 12 символов). Он защищает профили и пароли VPN.";
      $("unlockbtn").textContent=current.initialized?"Разблокировать":"Создать";return;
    }
    const v=current.vpn, prof=current.profiles.find(p=>p.id===v.profile);
    $("vpnstatus").textContent=(prof?prof.name+" · ":"")+(messages[v.state]??v.state);
    list("profiles",current.profiles.map(p=>{
      const active=v.profile===p.id&&!["offline","error","unsupported","auth_failed"].includes(v.state);
      const items=active?[button("Отключить",action("/api/vpn/disconnect"))]:[button("Подключить",action("/api/profiles/"+p.id+"/connect"))];
      if(active&&v.state==="otp")items.push(button("Ввести код",async()=>openDlg("otpdlg")));
      if(!active)items.push(button("Удалить",async()=>{if(confirm("Удалить профиль?"))await action("/api/profiles/"+p.id+"/delete")()}));
      return row(p.name,active?messages[v.state]:"OpenVPN",items);
    }),"Пока нет VPN. Прямые правила можно настроить и без него.");
    list("rules",current.rules.map(r=>{
      const route=r.route==="direct"?"напрямую":current.profiles.find(p=>p.id===r.route)?.name??"VPN";
      const status=!r.enabled?"выключено":r.route==="direct"||v.profile===r.route&&v.state==="online"?"включено":"ждёт VPN";
      return row(r.label,"127.0.0.1:"+r.port+" → "+r.target+":"+r.target_port+" · "+route+" · "+status,[button("Изменить",async()=>showRule(r)),button("Удалить",async()=>{if(confirm("Удалить правило?"))await action("/api/rules/"+r.id+"/delete")()})]);
    }),"Добавь правило. Например, локальный 13389 → Windows-ВМ:3389.");
    if(v.state==="otp"&&refresh.previous!==v.state&&!$("profiledlg").open&&!$("ruledlg").open){$("otpform").reset();openDlg("otpdlg")}
    if(v.state!=="otp"&&$("otpdlg").open)$("otpdlg").close();
    refresh.previous=v.state;
  }finally{busy=false}
}
function submit(id,fn){const f=$(id);f.onsubmit=e=>{e.preventDefault();const b=f.querySelector(".primary");b.disabled=true;guard(()=>fn(f),f).finally(()=>b.disabled=false)}}
submit("unlock",async f=>{await fetchJson("/api/unlock",{password:f.elements.password.value,create:!current.initialized});f.reset();await refresh()});
submit("profileform",async f=>{const file=f.elements.file.files[0];if(!file||file.size>196608)throw Error("Выбери .ovpn до 192 КБ");await fetchJson("/api/profiles",{name:f.elements.name.value.trim(),username:f.elements.username.value,password:f.elements.password.value,config:await file.text()});f.reset();$("profiledlg").close();await refresh()});
submit("ruleform",async f=>{const e=f.elements;await fetchJson("/api/rules"+(editing?"/"+editing:""),{label:e.label.value.trim(),route:e.route.value,port:Number(e.port.value),target:e.target.value.trim(),target_port:Number(e.target_port.value),enabled:e.enabled.checked});$("ruledlg").close();await refresh()});
submit("otpform",async f=>{const code=f.elements.code.value;f.reset();await fetchJson("/api/vpn/otp",{code});$("otpdlg").close();await refresh()});
$("lock").onclick=()=>guard(action("/api/lock"));$("addprofile").onclick=()=>{$("profileform").reset();openDlg("profiledlg")};$("addrule").onclick=()=>showRule(null);
for(const b of document.querySelectorAll(".close"))b.onclick=()=>{const d=b.closest("dialog");d.querySelector("form").reset();d.close()};
for(const d of document.querySelectorAll("dialog"))d.addEventListener("close",()=>d.querySelector("form").reset());
refresh().catch(e=>msg(e.message));setInterval(()=>{if(!document.hidden)refresh().catch(()=>{})},1500);
