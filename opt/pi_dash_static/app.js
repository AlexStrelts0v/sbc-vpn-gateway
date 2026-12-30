
const NS="http://www.w3.org/2000/svg";
function svgEl(tag,attrs,text){
  const el=document.createElementNS(NS,tag);
  if(attrs)for(const k in attrs)el.setAttribute(k,attrs[k]);
  if(text!==undefined)el.textContent=text;
  return el;
}
function mkEl(tag,cls,text){
  const el=document.createElement(tag);
  if(cls)el.className=cls;
  if(text!==undefined)el.textContent=text;
  return el;
}
function makeSpinnerSvg(){
  const s=svgEl("svg",{class:"ico ico-sm spin",viewBox:"0 0 24 24",fill:"none",stroke:"currentColor","stroke-width":"2.5"});
  s.appendChild(svgEl("circle",{cx:"12",cy:"12",r:"9",opacity:"0.25"}));
  s.appendChild(svgEl("path",{d:"M21 12a9 9 0 0 0-9-9","stroke-linecap":"round"}));
  return s;
}
function makeIcon(paths,cls){
  const s=svgEl("svg",{class:cls||"ico ico-sm",viewBox:"0 0 24 24",fill:"none",stroke:"currentColor","stroke-width":"2","stroke-linecap":"round","stroke-linejoin":"round"});
  for(const p of paths){
    if(p[0]==="circle")s.appendChild(svgEl("circle",p[1]));
    else if(p[0]==="line")s.appendChild(svgEl("line",p[1]));
    else if(p[0]==="rect")s.appendChild(svgEl("rect",p[1]));
    else if(p[0]==="polyline")s.appendChild(svgEl("polyline",p[1]));
    else s.appendChild(svgEl("path",p[1]));
  }
  return s;
}
function cssVar(name){
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()||"#888";
}

function isAsciiPin(v){
  return typeof v==="string"&&v.length>0&&/^[\x21-\x7e]+$/.test(v);
}
let httpDemoMode=(document.body&&document.body.getAttribute("data-http-demo")==="1"),authPromptActive=false,serverDemoChecked=httpDemoMode;
function isHttpDemo(){
  return httpDemoMode||(location.protocol==="http:"&&!!(lastApiData&&lastApiData.http_demo));
}
function shouldSendPinHeader(){
  if(isHttpDemo())return false;
  if(location.protocol==="http:"&&!serverDemoChecked)return false;
  return true;
}
function applyHttpDemoUi(on){
  const next=!!on;
  const changed=(next!==httpDemoMode);
  httpDemoMode=next;
  if(document.body){
    if(next)document.body.setAttribute("data-http-demo","1");
    else document.body.removeAttribute("data-http-demo");
  }
  const hideIds=["authbtn","openpinbtn","logoutbtn","xallbtn","p2pbtn","dnsbtn","rtbtn","nettopbtn","nettopcard","wgprofwrap","agresbtn","updcard","svcmgrcard","sysbottom","updcheckbtn","rebootbtn","logunit","loglvl","logsince","logrefbtn","expbtn"];
  for(const id of hideIds){
    const el=document.getElementById(id);
    if(!el)continue;
    if(next){
      if("disabled"in el)el.disabled=true;
      el.style.display="none";
      if(id==="loglvl"||id==="logsince"||id==="logunit")el.querySelectorAll("button").forEach(b=>{b.disabled=true});
    }else if(changed){
      el.style.display="";
      if(id!=="agresbtn"&&"disabled"in el)el.disabled=false;
      if(id==="loglvl"||id==="logsince"||id==="logunit")el.querySelectorAll("button").forEach(b=>{b.disabled=false});
    }
  }
  const dban=document.getElementById("demobanner");
  if(dban)dban.style.display=next?"flex":"none";
  const dinfo=document.getElementById("demoinfocard");
  if(dinfo)dinfo.style.display=next?"block":"none";
  const db=document.getElementById("demobadge");
  if(db)db.style.display=next?"inline-flex":"none";
  const ct=document.getElementById("ctrltitle");
  if(ct)ct.textContent=next?"Проверка связи":"Управление";
  const pi=document.getElementById("pininfo");
  if(pi)pi.textContent=next?"Гостевая витрина: доступны просмотр телеметрии, графиков, устройств и проверка связи.":"PIN хранится только в вашем браузере и используется для подтверждения управляющих действий.";
  const ds=document.getElementById("devsearch");
  if(ds)ds.placeholder=next?"Поиск по имени или IP...":"Поиск по имени, IP или MAC...";
  document.querySelectorAll("[data-agp],.ag-pause-bar,.bot-hint").forEach(el=>{
    if(next){el.style.display="none";if("disabled"in el)el.disabled=true;}
    else if(changed){el.style.display="";if("disabled"in el)el.disabled=false;}
  });
  const mp=document.getElementById("modepill");
  if(mp){
    mp.disabled=next;
    mp.style.cursor=next?"default":"pointer";
    mp.title=next?"Режим маршрутизации (только просмотр)":"Переключить режим маршрутизации";
  }
  if(next){
    setReauthBar(false);
    closeAuthModal(null);
    closePinModal();
    closeCmd();
    sysLogEntries=[];
    sysLogState="https_only";
    sysLogMsg="Системный журнал доступен только по HTTPS (:443).";
    renderSystemLogs();
  }
  if(changed){
    updateAuthUi();
    renderDevices();
    if(lastApiData)renderGateway(lastApiData);
  }
}
function sanitizeStoredPin(){
  try{
    const p=localStorage.getItem("dash_pin");
    if(p!==null&&!isAsciiPin(p)){
      localStorage.removeItem("dash_pin");
    }
  }catch(_){}
}
function readStoredPin(){
  try{
    const p=localStorage.getItem("dash_pin");
    if(!p)return "";
    if(!isAsciiPin(p)){
      localStorage.removeItem("dash_pin");
      return "";
    }
    return p;
  }catch(_){return ""}
}
function saveStoredPin(p){
  try{localStorage.setItem("dash_pin",p)}catch(_){}
  updateAuthUi();
}
function clearStoredPin(){
  try{localStorage.removeItem("dash_pin")}catch(_){}
  updateAuthUi();
}
function updateAuthUi(){
  const demo=isHttpDemo();
  const has=!!readStoredPin();
  const ab=document.getElementById("authbtn");
  if(ab){
    ab.textContent="";
    ab.className="hdr-btn"+(has?" authed":"");
    ab.title=has?"PIN сохранён (нажмите для выхода)":"Ввести PIN доступа";
    if(has){
      ab.appendChild(makeIcon([["rect",{x:"3",y:"11",width:"18",height:"11",rx:"2"}],["path",{d:"M7 11V7a5 5 0 0 1 9.9-1"}]],"ico ico-sm"));
    }else{
      ab.appendChild(makeIcon([["rect",{x:"3",y:"11",width:"18",height:"11",rx:"2"}],["path",{d:"M7 11V7a5 5 0 0 1 10 0v4"}]],"ico ico-sm"));
    }
  }
  const ps=document.getElementById("pinstate");
  if(ps){
    if(demo){
      ps.textContent="Витрина";
      ps.className="badge gw";
    }else{
      ps.textContent=has?"PIN сохранён":"PIN не сохранён";
      ps.className="badge "+(has?"ok":"gw");
    }
  }
  const lb=document.getElementById("logoutbtn");
  if(lb){
    const showLogout=!demo&&has;
    lb.style.display=showLogout?"":"none";
    lb.disabled=!showLogout;
  }
}

let sysLogEntries=[],logUnit="all",logLevel="warn",logSince="24h",logSinceManual=false,sysLogCtrl=null,sysLogState="nopin",sysLogMsg="";
const LOG_UNIT_SHORT={"wg-quick@wg0":"wg0","AdGuardHome":"AdGuard","xray-ai":"xray-ai","tg-bot":"tg-bot","pi-dash":"pi-dash","tailscaled":"tailscaled","ru-zone":"ru-zone","vpnpi-cert":"TLS-серт."};
const LOG_SINCE_LBL={"24h":"за 24 ч","boot":"с запуска","all":"за всё время"};
function syncLogSinceButtons(){
  document.querySelectorAll("#logsince button").forEach(x=>x.classList.toggle("active",x.dataset.since===logSince));
}
function syncLogLevelButtons(){
  document.querySelectorAll("#loglvl button").forEach(x=>x.classList.toggle("active",x.dataset.lv===logLevel));
}
function resetLogFilters(){
  logUnit="all";
  logLevel="warn";
  logSince="24h";
  logSinceManual=false;
  setLogUnit("all",false);
  syncLogLevelButtons();
  syncLogSinceButtons();
  loadSystemLogs(false,true);
}
function fmtTimeSec(d){
  return String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0")+":"+String(d.getSeconds()).padStart(2,"0");
}
function fmtLogTs(ts){
  if(!isNumVal(ts)||Number(ts)<=0)return "--:--:--";
  const d=new Date(Number(ts)*1000);
  return String(d.getDate()).padStart(2,"0")+"."+String(d.getMonth()+1).padStart(2,"0")+" "+fmtTimeSec(d);
}
function renderSystemLogs(){
  const box=document.getElementById("evlog");
  if(!box)return;
  box.removeAttribute("aria-busy");
  box.textContent="";
  if(sysLogState==="nopin"){
    const wrap=mkEl("div","log-empty");
    wrap.appendChild(mkEl("span","",sysLogMsg||"Для просмотра системного журнала нужен PIN."));
    const btn=mkEl("button","mini-btn","Ввести PIN");
    btn.type="button";
    btn.addEventListener("click",()=>{openAuthModal().then(p=>{if(p)loadSystemLogs(false,true)})});
    wrap.appendChild(btn);
    box.appendChild(wrap);
    return;
  }
  if(sysLogState==="https_only"){
    const wrap=mkEl("div","log-empty");
    wrap.appendChild(mkEl("span","",sysLogMsg||"Системный журнал доступен только по HTTPS (:443)"));
    box.appendChild(wrap);
    return;
  }
  if(sysLogState==="loading"){
    const wrap=mkEl("div","log-empty");
    wrap.appendChild(mkEl("span","","Загрузка системного журнала..."));
    box.appendChild(wrap);
    return;
  }
  if(sysLogState==="error"){
    const wrap=mkEl("div","log-empty");
    const msgEl=mkEl("span","",sysLogMsg||"Не удалось загрузить системный журнал.");
    msgEl.style.color="var(--err)";
    wrap.appendChild(msgEl);
    box.appendChild(wrap);
    return;
  }
  if(!sysLogEntries.length){
    const wrap=mkEl("div","log-empty");
    const sinceTxt=LOG_SINCE_LBL[logSince]||"за выбранный период";
    const emptyTxt=logLevel==="warn"?("Ошибок и предупреждений "+sinceTxt+" нет."):("Записей в журнале "+sinceTxt+" нет.");
    wrap.appendChild(mkEl("span","",emptyTxt));
    const acts=mkEl("div","log-empty-acts");
    if(logSince!=="all"){
      const allBtn=mkEl("button","mini-btn","Показать всё");
      allBtn.type="button";
      allBtn.addEventListener("click",()=>{
        logSince="all";
        logSinceManual=true;
        syncLogSinceButtons();
        loadSystemLogs(false,true);
      });
      acts.appendChild(allBtn);
    }
    if(logUnit!=="all"||logLevel!=="warn"||logSince!=="24h"){
      const rstBtn=mkEl("button","mini-btn","Сбросить фильтр");
      rstBtn.type="button";
      rstBtn.addEventListener("click",resetLogFilters);
      acts.appendChild(rstBtn);
    }
    if(acts.childNodes.length)wrap.appendChild(acts);
    box.appendChild(wrap);
    return;
  }
  const nowSec=Date.now()/1000;
  for(const e of sysLogEntries){
    const isStale=(logSince==="all"&&isNumVal(e.ts)&&Number(e.ts)>0&&(nowSec-Number(e.ts))>86400);
    const r=mkEl("div","log-row"+(isStale?" stale":""));
    r.appendChild(mkEl("span","log-ts",fmtLogTs(e.ts)));
    r.appendChild(mkEl("span","log-unit",LOG_UNIT_SHORT[e.unit]||e.unit||"sys"));
    const lv=(e.level==="err"||e.level==="warn"||e.level==="info")?e.level:"info";
    r.appendChild(mkEl("span","log-lv "+lv,lv));
    r.appendChild(mkEl("span","log-txt",String(e.msg||"")));
    box.appendChild(r);
  }
}
async function loadSystemLogs(promptPin,clearRows){
  if(isHttpDemo()){
    sysLogEntries=[];
    sysLogState="https_only";
    sysLogMsg="Системный журнал доступен только по HTTPS (:443)";
    renderSystemLogs();
    return;
  }
  let pin=readStoredPin();
  if(!pin&&promptPin)pin=await openAuthModal();
  if(!pin){
    sysLogEntries=[];
    sysLogState="nopin";
    sysLogMsg="";
    renderSystemLogs();
    return;
  }
  if(sysLogCtrl){try{sysLogCtrl.abort()}catch(_){}sysLogCtrl=null}
  const ctrl=new AbortController();
  sysLogCtrl=ctrl;
  const box=document.getElementById("evlog");
  const refBtn=document.getElementById("logrefbtn");
  const keepRows=(!clearRows&&sysLogState==="ok"&&sysLogEntries.length>0);
  if(refBtn){
    refBtn.disabled=true;
    refBtn.textContent="";
    refBtn.appendChild(makeSpinnerSvg());
    refBtn.appendChild(mkEl("span","","..."));
  }
  if(keepRows&&box){
    box.setAttribute("aria-busy","true");
  }else{
    sysLogState="loading";
    sysLogMsg="";
    renderSystemLogs();
  }
  const tOut=setTimeout(()=>ctrl.abort(),15000);
  try{
    const r=await fetch("/api/logs",{
      method:"POST",
      headers:{"X-Auth-Token":pin,"Content-Type":"application/json"},
      body:JSON.stringify({unit:logUnit,level:logLevel,since:logSince,limit:60}),
      signal:ctrl.signal
    });
    if(sysLogCtrl!==ctrl)return;
    if(r.status===401){
      clearStoredPin();
      sysLogEntries=[];
      sysLogState="nopin";
      sysLogMsg="Неверный PIN — введите его заново.";
      renderSystemLogs();
      toast("Неверный PIN","err");
      return;
    }
    if(r.status===429){
      const waitSec=parseRetryAfterSec(r,60);
      const msg429="Слишком много неверных попыток PIN — повтор через "+waitSec+" с.";
      if(keepRows&&box){
        box.removeAttribute("aria-busy");
        toast(msg429,"warn");
      }else{
        sysLogEntries=[];
        sysLogState="error";
        sysLogMsg=msg429;
        renderSystemLogs();
      }
      return;
    }
    let d=null;try{d=await r.json()}catch(_){}
    if(r.status===403){
      sysLogEntries=[];
      sysLogState="https_only";
      sysLogMsg=(d&&d.error==="HTTPS Required")?"Системный журнал доступен только по HTTPS (:443)":((d&&d.info)||"Доступ к системному журналу запрещён.");
      renderSystemLogs();
      return;
    }
    if(r.ok&&d&&d.ok){
      sysLogEntries=Array.isArray(d.entries)?d.entries:[];
      sysLogState="ok";
      sysLogMsg="";
      renderSystemLogs();
      return;
    }
    if(keepRows&&box){
      box.removeAttribute("aria-busy");
      toast((d&&d.info)||("Ошибка HTTP "+r.status),"err");
    }else{
      sysLogEntries=[];
      sysLogState="error";
      sysLogMsg=(d&&d.info)||("Ошибка HTTP "+r.status);
      renderSystemLogs();
    }
  }catch(e){
    if(sysLogCtrl!==ctrl)return;
    const errTxt=(e&&e.name==="AbortError")?"Таймаут загрузки журнала.":"Сбой сети при загрузке журнала.";
    if(keepRows&&box){
      box.removeAttribute("aria-busy");
      toast(errTxt,"err");
    }else{
      sysLogEntries=[];
      sysLogState="error";
      sysLogMsg=errTxt;
      renderSystemLogs();
    }
  }finally{
    clearTimeout(tOut);
    if(sysLogCtrl===ctrl){
      sysLogCtrl=null;
      if(box)box.removeAttribute("aria-busy");
      if(refBtn){
        refBtn.disabled=isHttpDemo();
        refBtn.textContent="Обновить";
      }
    }
  }
}

function toast(text,kind){
  const box=document.getElementById("toasts");
  if(!box)return;
  while(box.children.length>=3)box.removeChild(box.firstChild);
  const el=mkEl("div","toast "+(kind||""));
  const dot=mkEl("span","dot "+(kind==="ok"?"on":(kind==="err"?"off":(kind==="warn"?"warn":"stale"))));
  el.appendChild(dot);
  el.appendChild(mkEl("span","",text));
  box.appendChild(el);
  const dur=(kind==="err"||kind==="warn"||String(text||"").length>60)?5000:2800;
  setTimeout(()=>{if(el.parentNode)el.parentNode.removeChild(el)},dur);
}

function copyText(val,label){
  const done=()=>{toast("Скопировано: "+(label||val),"ok")};
  const fallback=()=>{
    try{
      const ta=document.createElement("textarea");
      ta.value=val;
      ta.setAttribute("readonly","");
      ta.style.position="fixed";
      ta.style.left="-9999px";
      ta.style.opacity="0";
      document.body.appendChild(ta);
      ta.select();
      const ok=document.execCommand("copy");
      document.body.removeChild(ta);
      if(ok)done();
      else toast("Не удалось скопировать","err");
    }catch(_){toast("Не удалось скопировать","err")}
  };
  if(navigator.clipboard&&window.isSecureContext){
    navigator.clipboard.writeText(val).then(done).catch(fallback);
  }else{
    fallback();
  }
}

function applyTheme(t){
  const next=t==="light"?"light":"dark";
  document.documentElement.setAttribute("data-theme",next);
  try{localStorage.setItem("dash_theme",next)}catch(_){}
  const metaTheme=document.querySelector('meta[name="theme-color"]');
  if(metaTheme)metaTheme.setAttribute("content",next==="light"?"#e9eff8":"#05070e");
  const btn=document.getElementById("themebtn");
  if(btn){
    btn.textContent="";
    if(next==="dark"){
      btn.appendChild(makeIcon([["circle",{cx:"12",cy:"12",r:"5"}],["line",{x1:"12",y1:"1",x2:"12",y2:"3"}],["line",{x1:"12",y1:"21",x2:"12",y2:"23"}],["line",{x1:"4.22",y1:"4.22",x2:"5.64",y2:"5.64"}],["line",{x1:"18.36",y1:"18.36",x2:"19.78",y2:"19.78"}],["line",{x1:"1",y1:"12",x2:"3",y2:"12"}],["line",{x1:"21",y1:"12",x2:"23",y2:"12"}],["line",{x1:"4.22",y1:"19.78",x2:"5.64",y2:"18.36"}],["line",{x1:"18.36",y1:"5.64",x2:"19.78",y2:"4.22"}]],"ico ico-sm"));
    }else{
      btn.appendChild(makeIcon([["path",{d:"M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"}]],"ico ico-sm"));
    }
  }
  renderAllCharts();
}
function toggleTheme(){
  const cur=document.documentElement.getAttribute("data-theme")==="light"?"light":"dark";
  const next=cur==="light"?"dark":"light";
  applyTheme(next);
}

let activeTab="overview";
function setTab(name){
  const valid=["overview","telemetry","devices","system"];
  if(!valid.includes(name))return;
  if(name!=="system"&&typeof closeLogUnitMenu==="function")closeLogUnitMenu(false);
  activeTab=name;
  for(const b of document.querySelectorAll(".tab")){
    b.setAttribute("aria-selected",b.dataset.tab===name?"true":"false");
  }
  for(const p of document.querySelectorAll(".pane")){
    p.classList.toggle("active",p.id==="pane-"+name);
  }
  if(name==="telemetry"||name==="overview")renderAllCharts();
  if(name==="system"){
    if(isHttpDemo()){
      sysLogEntries=[];sysLogState="https_only";sysLogMsg="Системный журнал доступен только по HTTPS (:443).";renderSystemLogs();
    }else if(firstPollDone){
      if(readStoredPin()){loadSystemLogs(false,false);}
      else{sysLogEntries=[];sysLogState="nopin";sysLogMsg="";renderSystemLogs();}
      loadUpdates(false);
    }
  }
}

const modalTriggers={};
function saveModalTrigger(id){
  const active=document.activeElement;
  if(active&&active!==document.body&&active!==document.documentElement&&!(active.closest&&active.closest(".modal-bg:not(.open)")))modalTriggers[id]=active;
}
function restoreModalTrigger(id){
  const el=modalTriggers[id];
  modalTriggers[id]=null;
  if(el&&el.isConnected&&!el.disabled&&typeof el.focus==="function"){
    try{el.focus()}catch(_){}
  }
}
function trapModalFocus(e){
  const ids=["confirm-modal","cmdmodal","authmodal","pinmodal"];
  let modal=null;
  for(const id of ids){
    const el=document.getElementById(id);
    if(el&&el.classList.contains("open")){modal=el;break;}
  }
  if(!modal)return;
  const raw=Array.from(modal.querySelectorAll('button:not([disabled]),[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'));
  const items=raw.filter(el=>el.offsetParent!==null);
  if(!items.length){e.preventDefault();return;}
  const first=items[0],last=items[items.length-1],actEl=document.activeElement;
  if(e.shiftKey){
    if(actEl===first||!modal.contains(actEl)){e.preventDefault();last.focus();}
  }else if(actEl===last||!modal.contains(actEl)){
    e.preventDefault();first.focus();
  }
}

let confirmResolver=null,confirmFocusTimer=null;
function openConfirmModal(opts){
  const cfg=opts||{};
  const m=document.getElementById("confirm-modal");
  const tEl=document.getElementById("confirm-title");
  const txtEl=document.getElementById("confirm-text");
  const okBtn=document.getElementById("confirm-ok");
  const cBtn=document.getElementById("confirm-cancel");
  if(!m||!tEl||!txtEl||!okBtn||!cBtn)return Promise.resolve(false);
  if(confirmFocusTimer){clearTimeout(confirmFocusTimer);confirmFocusTimer=null;}
  if(confirmResolver){const prev=confirmResolver;confirmResolver=null;prev(false);}
  if(!m.classList.contains("open"))saveModalTrigger("confirm-modal");
  tEl.textContent=String(cfg.title||"Подтверждение");
  txtEl.textContent=String(cfg.text||"");
  okBtn.textContent=String(cfg.confirmLabel||"Подтвердить");
  const tone=cfg.tone==="danger"?"danger":(cfg.tone==="warn"?"warn":"");
  okBtn.className="mbtn"+(tone?" "+tone:"");
  return new Promise(resolve=>{
    confirmResolver=resolve;
    m.classList.add("open");
    confirmFocusTimer=setTimeout(()=>{confirmFocusTimer=null;if(m.classList.contains("open"))cBtn.focus()},20);
  });
}
function closeConfirmModal(result){
  if(confirmFocusTimer){clearTimeout(confirmFocusTimer);confirmFocusTimer=null;}
  const m=document.getElementById("confirm-modal");
  const wasOpen=!!(m&&m.classList.contains("open"));
  if(m)m.classList.remove("open");
  if(wasOpen)restoreModalTrigger("confirm-modal");
  if(confirmResolver){const r=confirmResolver;confirmResolver=null;r(!!result);}
}

async function confirmToggleXrayAll(triggerBtn){
  if(isHttpDemo())return;
  const isXall=!!(lastApiData&&lastApiData.xray_all);
  const isAuto=!!(isXall&&lastApiData&&lastApiData.xray_all_auto);
  const ok=await openConfirmModal(isXall?{
    title:"Вернуть «Штатный (WG)»?",
    text:(isAuto
      ?"Внимание: режим «Всё через Xray · авто» был включён автоматически (возможно, из-за недоступности wg0). При ручном возврате зарубежный трафик может пропасть, если туннель ещё не восстановился. "
      :"")+"Весь зарубежный трафик вернётся в «Штатный (WG)» через WireGuard (wg0). Активные соединения кратковременно переподключатся.",
    confirmLabel:"Штатный (WG)",
    tone:"warn"
  }:{
    title:"Включить «Всё через Xray»?",
    text:"Весь зарубежный TCP-трафик пойдёт через Xray (слот fast) вместо WireGuard (wg0). Зарубежный UDP (кроме DNS и NTP) будет заблокирован. Активные соединения кратковременно переподключатся.",
    confirmLabel:"Всё через Xray",
    tone:"danger"
  });
  if(!ok)return;
  return act("/xray_all",triggerBtn||document.getElementById("xallbtn"),{label:"Всё через Xray",body:{enable:!isXall}});
}

function toggleP2pBlock(btn){
  if(isHttpDemo())return;
  const isP2p=!!(lastApiData&&lastApiData.p2p_block);
  return act("/p2p_block",btn||document.getElementById("p2pbtn"),{label:"Блок торрентов",body:{enable:!isP2p}});
}

const SVC_RESTART_META={
  "AdGuardHome":{
    label:"AdGuard",
    title:"Перезапустить AdGuard?",
    text:"Кратковременно пропадёт DNS/DHCP в домашней сети (~1–3 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "xray-ai":{
    label:"Xray",
    title:"Перезапустить Xray?",
    text:"Прервутся активные ИИ- и Telegram-прокси (~1–3 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "wg-quick@wg0":{
    label:"WireGuard (wg0)",
    title:"Перезапустить WireGuard (wg0)?",
    text:"Переподключится зарубежный туннель WireGuard (~2–5 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "tg-bot":{
    label:"Telegram-бот",
    title:"Перезапустить Telegram-бот?",
    text:"Telegram-бот и связь панели с ботом кратковременно перезапустятся (~1–3 сек).",
    confirmLabel:"Перезапустить",
    tone:"warn"
  },
  "pi-dash":{
    label:"Веб-панель",
    title:"Перезапустить веб-панель?",
    text:"Веб-панель переподключится через пару секунд.",
    confirmLabel:"Перезапустить",
    tone:"warn"
  }
};

async function restartServiceConfirm(svc,btn){
  if(isHttpDemo())return;
  const meta=SVC_RESTART_META[svc];
  if(!meta)return;
  const ok=await openConfirmModal(meta);
  if(!ok)return;
  await act("/api/service/restart",btn,{
    label:"Рестарт "+(meta.label||svc),
    body:{service:svc},
    timeout:55000,
    onOk:res=>{
      if(res&&res.delayed&&svc==="pi-dash"){
        selfRestartUntilMs=Date.now()+12000;
        setConnState(false,"restarting",{restarting:true});
        setTimeout(()=>{u();},3000);
      }
    }
  });
}

async function rebootSystemConfirm(btn){
  if(isHttpDemo())return;
  const ok=await openConfirmModal({
    title:"Перезагрузить шлюз?",
    text:"Интернет и связь в домашней сети пропадут на 1–2 минуты. Продолжить?",
    confirmLabel:"Перезагрузить",
    tone:"danger"
  });
  if(!ok)return;
  await act("/api/system/reboot",btn,{
    label:"Ребут",
    body:{},
    timeout:15000
  });
}

const UPD_URL_PATHS=[
  "/AdguardTeam/AdGuardHome/releases/",
  "/XTLS/Xray-core/releases/"
];
function isSafeGithubReleaseUrl(url){
  if(typeof url!=="string"||!url)return false;
  try{
    const uObj=new URL(url);
    if(uObj.protocol!=="https:"||uObj.hostname.toLowerCase()!=="github.com")return false;
    if(uObj.username||uObj.password||(uObj.port&&uObj.port!=="443"))return false;
    return UPD_URL_PATHS.some(p=>uObj.pathname.startsWith(p));
  }catch(_){return false;}
}
function isSafeGithubProjectUrl(url,repo){
  if(typeof url!=="string"||!url||typeof repo!=="string"||!repo)return false;
  if(!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)||repo.includes(".."))return false;
  try{
    const uObj=new URL(url);
    if(uObj.protocol!=="https:"||uObj.hostname.toLowerCase()!=="github.com")return false;
    if(uObj.username||uObj.password||(uObj.port&&uObj.port!=="443"))return false;
    return uObj.pathname.startsWith("/"+repo+"/");
  }catch(_){return false;}
}
let updatesLoadedAt=0,lastUpdatesData=null,updatesCtrl=null,updatesGen=0;
const UPDATES_TTL_MS=900000;
function renderUpdates(data){
  const box=document.getElementById("updlist");
  const meta=document.getElementById("updmeta");
  if(!box)return;
  box.textContent="";
  if(meta)meta.textContent="";
  if(!data||typeof data!=="object"){
    box.appendChild(mkEl("div","sub","Не удалось получить информацию об обновлениях."));
    return;
  }
  if(!data.demo&&!data.never_checked)lastUpdatesData=data;
  const note="Установка обновления проекта выполняется из Telegram-бота.";
  if(data.demo===true){
    box.appendChild(mkEl("div","sub","Проверка обновлений отключена в демо-режиме."));
    if(meta)meta.textContent="Демо-режим: сетевые запросы отключены (нужен HTTPS). "+note;
    return;
  }
  if(data.never_checked===true){
    box.appendChild(mkEl("div","sub","Не проверялось. Нажмите «Проверить обновления»."));
    if(meta)meta.textContent=note;
    return;
  }
  if(data.project&&typeof data.project==="object"){
    const pr=data.project;
    const pst=String(pr.status||"unknown");
    const row=mkEl("div","upd-row");
    const main=mkEl("div","upd-main");
    const nm=mkEl("div","upd-name");
    nm.appendChild(mkEl("span","","Проект (Git)"));
    let bCls="badge gw",bTxt="Неизвестно";
    if(pst==="unconfigured"){bCls="badge gw";bTxt="Не настроен";}
    else if(pst==="up_to_date"){bCls="badge ok";bTxt="Актуально";}
    else if(pst==="update_available"){bCls="badge";bTxt="Есть обновление";}
    else if(pr.error){bCls="badge err";bTxt="Ошибка";}
    nm.appendChild(mkEl("span",bCls,bTxt));
    main.appendChild(nm);
    if(!pr.configured){
      main.appendChild(mkEl("div","sub",pr.error?String(pr.error):"Репозиторий не задан — обновление проекта проверяется после настройки на шлюзе."));
    }else{
      const isBr=pr.mode==="branch";
      const inst=isBr?(pr.installed_sha?String(pr.installed_sha).slice(0,12):"не определён"):(pr.installed_version||"не определена");
      const lat=isBr?(pr.latest_sha?String(pr.latest_sha).slice(0,12):"не получен"):(pr.latest_version||"не получена");
      main.appendChild(mkEl("div","upd-ver",inst+" → "+lat));
      if(pr.error)main.appendChild(mkEl("div","sub",String(pr.error)));
    }
    row.appendChild(main);
    const right=mkEl("div","upd-right");
    if(pr.published_at)right.appendChild(mkEl("span","sub",String(pr.published_at).slice(0,10)));
    if(pr.configured&&isSafeGithubProjectUrl(pr.url,pr.repo)){
      const a=document.createElement("a");
      a.className="upd-link";
      a.href=pr.url;
      a.target="_blank";
      a.rel="noopener noreferrer";
      a.textContent=pr.mode==="branch"?"Коммит":"Релиз";
      right.appendChild(a);
    }
    row.appendChild(right);
    box.appendChild(row);
  }
  for(const [k,defName] of [["adguard","AdGuard Home"],["xray","Xray-core"]]){
    const it=(data[k]&&typeof data[k]==="object")?data[k]:{};
    const st=String(it.status||"unknown");
    const row=mkEl("div","upd-row");
    const main=mkEl("div","upd-main");
    const nm=mkEl("div","upd-name");
    nm.appendChild(mkEl("span","",it.name||defName));
    let bCls="badge gw",bTxt="Неизвестно";
    if(st==="up_to_date"){bCls="badge ok";bTxt="Актуально";}
    else if(st==="update_available"){bCls="badge";bTxt="Есть обновление";}
    nm.appendChild(mkEl("span",bCls,bTxt));
    main.appendChild(nm);
    const inst=it.installed||"не определена";
    const lat=it.latest||"не получена";
    main.appendChild(mkEl("div","upd-ver",inst+" → "+lat));
    if(it.error)main.appendChild(mkEl("div","sub",String(it.error)));
    row.appendChild(main);
    const right=mkEl("div","upd-right");
    if(it.published_at)right.appendChild(mkEl("span","sub",String(it.published_at).slice(0,10)));
    if(isSafeGithubReleaseUrl(it.url)){
      const a=document.createElement("a");
      a.className="upd-link";
      a.href=it.url;
      a.target="_blank";
      a.rel="noopener noreferrer";
      a.textContent="О релизе";
      right.appendChild(a);
    }
    row.appendChild(right);
    box.appendChild(row);
  }
  if(meta){
    if(data.cooldown)meta.textContent="Повторная проверка доступна раз в 60 с (показан кэш). "+note;
    else if(data.stale)meta.textContent="Кэш устарел (старше 15 мин) — нажмите «Проверить обновления». "+note;
    else if(data.cached)meta.textContent="Данные из кэша (TTL 15 мин). "+note;
    else if(isNumVal(data.checked_at)&&Number(data.checked_at)>0){
      meta.textContent="Проверено: "+fmtTimeSec(new Date(Number(data.checked_at)*1000))+". "+note;
    }else{
      meta.textContent=note;
    }
  }
}
async function loadUpdates(force,btn){
  const box=document.getElementById("updlist");
  const meta=document.getElementById("updmeta");
  if(!box)return;
  if(!force&&updatesLoadedAt&&(Date.now()-updatesLoadedAt)<UPDATES_TTL_MS&&!isHttpDemo())return;
  if(force){
    if(isHttpDemo())return;
    const p=await getPin();
    if(!p)return;
    const savedBtnNodes=btn?cloneChildren(btn):null;
    if(btn){
      btn.disabled=true;
      btn.textContent="";
      btn.appendChild(makeSpinnerSvg());
      btn.appendChild(mkEl("span","","Проверка..."));
    }
    const showUpdErr=(msg)=>{
      if(lastUpdatesData){
        renderUpdates(lastUpdatesData);
        if(meta){
          meta.textContent=msg+" (показан предыдущий результат)";
          meta.style.color="var(--err)";
        }
        return;
      }
      box.textContent="";
      const er=mkEl("div","sub",msg);
      er.style.color="var(--err)";
      box.appendChild(er);
    };
    if(meta)meta.style.color="";
    if(!lastUpdatesData){
      box.textContent="";
      const ldRow=mkEl("div","log-empty");
      const ldWrap=mkEl("span","");
      ldWrap.style.display="inline-flex";
      ldWrap.style.alignItems="center";
      ldWrap.style.gap="7px";
      ldWrap.appendChild(makeSpinnerSvg());
      ldWrap.appendChild(mkEl("span","","Проверяю обновления..."));
      ldRow.appendChild(ldWrap);
      box.appendChild(ldRow);
    }else if(meta){
      meta.textContent="Проверяю обновления...";
    }
    try{
      const r=await fetchWithTimeout("/api/updates/check",{
        method:"POST",
        headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
        body:"{}"
      },35000);
      if(r.status===401){
        clearStoredPin();
        updatesLoadedAt=0;
        const msg="Неверный PIN — введите его заново.";
        box.textContent="";
        const wrap=mkEl("div","log-empty");
        const em=mkEl("span","",msg);
        em.style.color="var(--err)";
        wrap.appendChild(em);
        const pb=mkEl("button","mini-btn","Ввести PIN");
        pb.type="button";
        pb.addEventListener("click",()=>{openAuthModal().then(np=>{if(np){setReauthBar(false);loadUpdates(false);uh(true)}})});
        wrap.appendChild(pb);
        box.appendChild(wrap);
        toast("Неверный PIN","err");
        return;
      }
      let d=null;try{d=await r.json();}catch(_){}
      if(r.ok&&d&&d.ok){
        updatesLoadedAt=Date.now();
        if(meta)meta.style.color="";
        renderUpdates(d);
        toast(d.cooldown?"Показан кэш (повтор через 60 с)":"Проверка обновлений завершена",d.cooldown?"warn":"ok");
      }else{
        const errMsg=(d&&d.info)||("Ошибка HTTP "+r.status);
        showUpdErr(errMsg);
        toast(errMsg,r.status===409?"warn":"err");
      }
    }catch(_){
      const netMsg="Сбой сети при проверке обновлений.";
      showUpdErr(netMsg);
      toast(netMsg,"err");
    }finally{
      if(btn){
        btn.disabled=isHttpDemo();
        if(savedBtnNodes)restoreChildren(btn,savedBtnNodes);
      }
    }
    return;
  }
  if(updatesCtrl){try{updatesCtrl.abort()}catch(_){}updatesCtrl=null}
  const gen=++updatesGen;
  const ctrl=new AbortController();
  updatesCtrl=ctrl;
  const tOut=setTimeout(()=>ctrl.abort(),15000);
  try{
    const curPin=shouldSendPinHeader()?readStoredPin():"";
    const hdrs=curPin?{"X-Auth-Token":curPin}:{};
    const r=await fetch("/api/updates",{headers:hdrs,signal:ctrl.signal});
    if(gen!==updatesGen)return;
    if(r.status===401){
      if(curPin)clearStoredPin();
      updatesLoadedAt=0;
      box.textContent="";
      const wrap=mkEl("div","log-empty");
      wrap.appendChild(mkEl("span","","Для просмотра обновлений нужен PIN."));
      if(!isHttpDemo()){
        const pb=mkEl("button","mini-btn","Ввести PIN");
        pb.type="button";
        pb.addEventListener("click",()=>{openAuthModal().then(p=>{if(p){setReauthBar(false);loadUpdates(false);uh(true)}})});
        wrap.appendChild(pb);
      }
      box.appendChild(wrap);
      return;
    }
    if(r.status===429){
      const waitSec=parseRetryAfterSec(r,60);
      updatesLoadedAt=0;
      box.textContent="";
      box.appendChild(mkEl("div","sub","Слишком много неверных попыток PIN — повтор через "+waitSec+" с."));
      setConnState(false,"429",{retrySec:waitSec});
      return;
    }
    let d=null;try{d=await r.json();}catch(_){}
    if(gen!==updatesGen)return;
    if(r.ok&&d&&d.ok){
      updatesLoadedAt=(d.never_checked||d.stale)?0:Date.now();
      if(meta)meta.style.color="";
      renderUpdates(d);
    }else if(!lastUpdatesData){
      box.textContent="";
      box.appendChild(mkEl("div","sub",(d&&d.info)||"Не удалось загрузить статус обновлений."));
    }
  }catch(e){
    if(gen!==updatesGen)return;
    if(!lastUpdatesData){
      box.textContent="";
      box.appendChild(mkEl("div","sub","Сбой сети при загрузке обновлений."));
    }
  }finally{
    clearTimeout(tOut);
    if(updatesCtrl===ctrl)updatesCtrl=null;
  }
}

let authResolver=null,authFocusTimer=null;
function openAuthModal(){
  if(isHttpDemo())return Promise.resolve(null);
  return new Promise(resolve=>{
    if(authFocusTimer){clearTimeout(authFocusTimer);authFocusTimer=null;}
    if(authResolver){const prev=authResolver;authResolver=null;prev(null);}
    authResolver=resolve;
    const m=document.getElementById("authmodal");
    const inp=document.getElementById("authinp");
    const err=document.getElementById("autherr");
    if(m&&!m.classList.contains("open"))saveModalTrigger("authmodal");
    if(err)err.textContent="";
    if(inp)inp.value="";
    if(m)m.classList.add("open");
    authFocusTimer=setTimeout(()=>{authFocusTimer=null;if(m&&m.classList.contains("open")&&inp)inp.focus()},30);
  });
}
function closeAuthModal(val){
  if(authFocusTimer){clearTimeout(authFocusTimer);authFocusTimer=null;}
  const m=document.getElementById("authmodal");
  const inp=document.getElementById("authinp");
  const wasOpen=!!(m&&m.classList.contains("open"));
  if(m)m.classList.remove("open");
  if(inp)inp.value="";
  if(wasOpen)restoreModalTrigger("authmodal");
  if(authResolver){const r=authResolver;authResolver=null;r(val||null)}
}
async function getPin(){
  if(isHttpDemo())return null;
  const p=readStoredPin();
  if(p)return p;
  return await openAuthModal();
}

function logoutPin(){
  clearStoredPin();
  if(sysLogCtrl){try{sysLogCtrl.abort()}catch(_){}sysLogCtrl=null}
  if(updatesCtrl){try{updatesCtrl.abort()}catch(_){}updatesCtrl=null}
  updatesGen++;
  lastUpdatesData=null;
  updatesLoadedAt=0;
  const updBox=document.getElementById("updlist"),updMeta=document.getElementById("updmeta");
  if(updBox){
    updBox.textContent="";
    updBox.appendChild(mkEl("div","sub","Для просмотра обновлений нужен PIN."));
  }
  if(updMeta)updMeta.textContent="";
  const ntBox=document.getElementById("nettoplist");
  if(ntBox){
    ntBox.textContent="";
    ntBox.appendChild(mkEl("div","sub","Нажмите «Показать топ», чтобы увидеть самые активные устройства."));
  }
  sysLogEntries=[];
  sysLogState="nopin";
  sysLogMsg="";
  renderSystemLogs();
  toast("PIN удалён","ok");
}
function confirmLogoutPin(){
  if(!readStoredPin())return;
  openConfirmModal({
    title:"Удалить сохранённый PIN?",
    text:"PIN будет удалён из этого браузера. Для управляющих действий и журнала его потребуется ввести снова.",
    confirmLabel:"Выйти",
    tone:"warn"
  }).then(ok=>{if(ok)logoutPin()});
}
let pinFocusTimer=null;
function openPinModal(){
  if(isHttpDemo())return;
  const el=document.getElementById("pinmodal"),err=document.getElementById("pinerr");
  if(!el)return;
  if(pinFocusTimer){clearTimeout(pinFocusTimer);pinFocusTimer=null;}
  if(!el.classList.contains("open"))saveModalTrigger("pinmodal");
  if(err)err.textContent="";
  for(const id of ["pincur","pinnew","pinrep"]){const x=document.getElementById(id);if(x)x.value=""}
  el.classList.add("open");
  pinFocusTimer=setTimeout(()=>{pinFocusTimer=null;const c=document.getElementById("pincur");if(el.classList.contains("open")&&c)c.focus()},30);
}
function closePinModal(){
  if(pinFocusTimer){clearTimeout(pinFocusTimer);pinFocusTimer=null;}
  const el=document.getElementById("pinmodal");
  const wasOpen=!!(el&&el.classList.contains("open"));
  if(el)el.classList.remove("open");
  for(const id of ["pincur","pinnew","pinrep"]){const x=document.getElementById(id);if(x)x.value=""}
  const err=document.getElementById("pinerr");if(err)err.textContent="";
  if(wasOpen)restoreModalTrigger("pinmodal");
}
function validatePinClient(v){
  if(typeof v!=="string"||v.length<4||v.length>32)return "Длина нового PIN должна быть от 4 до 32 символов.";
  if(!/^[\x21-\x7e]{4,32}$/.test(v)||/['"$`\\]/.test(v))return "Допустимы только латинские буквы, цифры и спецсимволы без пробелов, кавычек, $, ` и \\.";
  if(v.toLowerCase()==="your_pin_here")return "Этот шаблонный PIN запрещён — придумайте свой.";
  return "";
}
function submitPin(ev){
  ev.preventDefault();
  if(isHttpDemo()){closePinModal();return}
  const cur=document.getElementById("pincur").value;
  const nw=document.getElementById("pinnew").value;
  const rep=document.getElementById("pinrep").value;
  const err=document.getElementById("pinerr"),btn=document.getElementById("pinsave");
  if(!isAsciiPin(cur)){err.textContent="Текущий PIN должен содержать только латинские буквы, цифры и допустимые символы.";return}
  const vErr=validatePinClient(nw);
  if(vErr){err.textContent=vErr;return}
  if(nw!==rep){err.textContent="Новые PIN не совпадают.";return}
  err.textContent="";btn.disabled=true;btn.textContent="Сохранение...";
  fetchWithTimeout("/change_pin",{
    method:"POST",
    headers:{"X-Auth-Token":cur,"Content-Type":"application/json"},
    body:JSON.stringify({current_pin:cur,new_pin:nw})
  },10000).then(async r=>{
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d&&d.ok){
      saveStoredPin(nw);
      closePinModal();
      toast("PIN обновлён","ok");
      if(activeTab==="system")loadSystemLogs(false);
    }else if(r.status===429){
      const waitSec=parseRetryAfterSec(r,60);
      err.textContent="Слишком много попыток. Повторите через "+waitSec+" с.";
    }else{
      err.textContent=(d&&d.info)?d.info:(r.status===401?"Неверный текущий PIN.":"Ошибка смены PIN ("+r.status+")");
    }
  }).catch(()=>{err.textContent="Сбой сети"}).finally(()=>{btn.disabled=false;btn.textContent="Сохранить"});
}

async function fetchWithTimeout(url,opts,timeoutMs){
  const ctrl=new AbortController();
  const t=setTimeout(()=>ctrl.abort(),timeoutMs||10000);
  try{
    return await fetch(url,Object.assign({},opts||{},{signal:ctrl.signal}));
  }finally{
    clearTimeout(t);
  }
}

function cloneChildren(el){
  const arr=[];
  for(const c of el.childNodes)arr.push(c.cloneNode(true));
  return arr;
}
function restoreChildren(el,nodes){
  el.textContent="";
  for(const c of nodes)el.appendChild(c);
}

async function act(url,btn,opts){
  if(isHttpDemo()){toast("Режим просмотра: управление доступно по HTTPS","warn");return null}
  const cfg=opts||{};
  if(btn&&btn.disabled)return;
  const p=await getPin();
  if(!p)return;
  const savedNodes=btn?cloneChildren(btn):null;
  const mp=document.getElementById("modepill");
  const isXallReq=(url==="/xray_all");
  const isP2pReq=(url==="/p2p_block");
  if(isXallReq){busyXall=true;if(mp)mp.disabled=true;}
  if(isP2pReq)busyP2p=true;
  if(btn){
    btn.disabled=true;
    btn.textContent="";
    btn.appendChild(makeSpinnerSvg());
    btn.appendChild(mkEl("span","","..."));
  }
  const hdrs={"X-Auth-Token":p};
  const fetchOpts={method:"POST",headers:hdrs};
  if(cfg.body!==undefined){
    hdrs["Content-Type"]="application/json";
    fetchOpts.body=JSON.stringify(cfg.body);
  }
  try{
    const r=await fetchWithTimeout(url,fetchOpts,cfg.timeout||75000);
    if(r.status===401){
      clearStoredPin();
      toast("Неверный PIN","err");
      return null;
    }
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok){
      const msgTxt=(d&&d.info)?d.info:(cfg.okText||"Готово");
      if(!cfg.silentMsg)toast(msgTxt,"ok");
      if(cfg.onOk)cfg.onOk(d);
      u();
      return d||{ok:true};
    }else{
      const errTxt=(d&&d.info)?d.info:("Ошибка HTTP "+r.status);
      toast(errTxt,(r.status===409||r.status===429)?"warn":"err");
      return null;
    }
  }catch(e){
    const isAbort=e&&e.name==="AbortError";
    const errTxt=isAbort?"Таймаут запроса":"Сбой сети";
    toast(errTxt,"err");
    return null;
  }finally{
    if(isXallReq){busyXall=false;if(mp)mp.disabled=isHttpDemo();}
    if(isP2pReq)busyP2p=false;
    if(btn){
      if(btn.id==="agresbtn")updateAgTimerUi();
      else btn.disabled=isHttpDemo();
      if((btn.id==="xallbtn"||btn.id==="p2pbtn")&&lastApiData)renderGateway(lastApiData);
      else if(savedNodes)restoreChildren(btn,savedNodes);
    }
  }
}

const PROBE_STORAGE_KEY="vpnpi_last_probe";
function saveLastProbe(res){
  try{
    if(res&&typeof res==="object"&&Array.isArray(res.results)){
      sessionStorage.setItem(PROBE_STORAGE_KEY,JSON.stringify(res));
    }
  }catch(_){}
}
function loadLastProbe(){
  try{
    const raw=sessionStorage.getItem(PROBE_STORAGE_KEY);
    if(!raw)return null;
    const obj=JSON.parse(raw);
    if(obj&&typeof obj==="object"&&Array.isArray(obj.results))return obj;
  }catch(_){}
  return null;
}

function applyProbeResult(res){
  lastProbe=res;
  saveLastProbe(res);
  renderProbeMap();
  const items=res.results||[];
  const okCnt=items.filter(x=>x.ok).length;
  const hasWarn=items.some(x=>x.ok&&(x.status==="warn"||x.code==="WARN"));
  const tot=items.length;
  if(!res.all_ok)toast("Связь: "+okCnt+"/"+tot+" ОК","warn");
  else if(hasWarn)toast("Связь: "+okCnt+"/"+tot+" (предупреждение)","warn");
  else toast("Связь: "+okCnt+"/"+tot+" ОК","ok");
}
async function runProbe(triggerBtn){
  const b1=document.getElementById("prbbtn"),b2=document.getElementById("prbbtn2");
  if(busyProbe)return null;
  const btns=[b1,b2].filter(Boolean);
  if(triggerBtn&&!btns.includes(triggerBtn))btns.push(triggerBtn);
  const saved=btns.map(el=>[el,cloneChildren(el)]);
  busyProbe=true;
  for(const el of btns){
    el.disabled=true;
    el.textContent="";
    el.appendChild(makeSpinnerSvg());
    el.appendChild(mkEl("span","","..."));
  }
  try{
    if(isHttpDemo()){
      const r=await fetchWithTimeout("/probe",{method:"POST"},15000);
      let j=null;try{j=await r.json()}catch(_){}
      if(r.ok&&j){
        applyProbeResult(j);
        return j;
      }
      const errTxt=(j&&j.info)?j.info:("Ошибка HTTP "+r.status);
      toast(errTxt,(r.status===409||r.status===429)?"warn":"err");
      return null;
    }
    return await act("/probe",null,{label:"Проверка связи",okText:"Проверка завершена",timeout:15000,silentMsg:true,onOk:applyProbeResult});
  }catch(e){
    toast((e&&e.name==="AbortError")?"Таймаут запроса":"Сбой сети","err");
    return null;
  }finally{
    busyProbe=false;
    for(const [el,nodes] of saved){
      el.disabled=false;
      restoreChildren(el,nodes);
    }
  }
}

const PROBE_SHORT={dns:"DNS",wg0:"WG",best:"AI",fast:"Fast",tg:"TG"};
const PROBE_REMOTE_IDS=new Set(["wg0","best","fast","tg"]);
function isProbeSlowMs(id,ms){
  if(!isNumVal(ms))return false;
  const thr=PROBE_REMOTE_IDS.has(String(id||""))?350:120;
  return Number(ms)>=thr;
}
let lastProbe=null;
function renderProbeMini(){
  const mini=document.getElementById("probemin");
  if(!mini)return;
  mini.textContent="";
  const byId={};
  const routeItems=[];
  if(lastProbe&&Array.isArray(lastProbe.results)){
    for(const r of lastProbe.results){
      byId[r.id]=r;
      if(String(r.id||"").startsWith("route_"))routeItems.push(r);
    }
  }
  for(const cid of ["dns","wg0","best","fast","tg"]){
    const r=byId[cid];
    let cls="pm-chip",dotCls="dot stale",msTxt="—";
    if(r){
      if(r.ok){
        const mv=isNumVal(r.ms)?Number(r.ms):0;
        const slowOrWarn=!!(r.status==="warn"||r.code==="WARN"||isProbeSlowMs(cid,r.ms));
        cls+=slowOrWarn?" warn":" ok";
        dotCls="dot "+(slowOrWarn?"warn":"on");
        msTxt=isNumVal(r.ms)?Math.round(mv)+" мс":"OK";
      }else{
        cls+=" err";
        dotCls="dot off";
        msTxt="сбой";
      }
    }
    const chip=mkEl("button",cls);
    chip.type="button";
    const top=mkEl("span","pm-top");
    top.appendChild(mkEl("span",dotCls));
    top.appendChild(document.createTextNode(PROBE_SHORT[cid]||cid));
    chip.appendChild(top);
    chip.appendChild(mkEl("span","pm-ms",msTxt));
    chip.onclick=()=>{setTab("telemetry");const pc=document.getElementById("probecard");if(pc)pc.scrollIntoView({behavior:"smooth",block:"start"})};
    mini.appendChild(chip);
  }
  const rFail=routeItems.filter(x=>!x.ok).length;
  const rWarn=routeItems.filter(x=>x.ok&&(x.status==="warn"||x.code==="WARN")).length;
  const rOk=routeItems.length-rFail;
  const rTot=routeItems.length;
  let rCls="pm-chip",rDot="dot stale",rTxt="—";
  if(rTot>0){
    if(rFail>0){rCls+=" err";rDot="dot off";}
    else if(rWarn>0){rCls+=" warn";rDot="dot warn";}
    else{rCls+=" ok";rDot="dot on";}
    rTxt=rOk+"/"+rTot;
  }
  const rChip=mkEl("button",rCls);
  rChip.type="button";
  const rTop=mkEl("span","pm-top");
  rTop.appendChild(mkEl("span",rDot));
  rTop.appendChild(document.createTextNode("Маршр."));
  rChip.appendChild(rTop);
  rChip.appendChild(mkEl("span","pm-ms",rTxt));
  rChip.onclick=()=>{setTab("telemetry");const pc=document.getElementById("probecard");if(pc)pc.scrollIntoView({behavior:"smooth",block:"start"})};
  mini.appendChild(rChip);
}
function renderProbeMap(){
  renderProbeMini();
  const box=document.getElementById("probemap"),tsEl=document.getElementById("probets");
  if(!box)return;
  if(!lastProbe||!Array.isArray(lastProbe.results)){
    if(tsEl)tsEl.textContent="Не запускалась";
    return;
  }
  if(tsEl)tsEl.textContent="Проверено в "+fmtTimeSec(new Date((lastProbe.ts||Math.floor(Date.now()/1000))*1000));
  box.textContent="";
  let maxMs=50;
  for(const r of lastProbe.results){if(isNumVal(r.ms)&&Number(r.ms)>maxMs)maxMs=Number(r.ms)}
  for(const r of lastProbe.results){
    const isWarn=!!(r.ok&&(r.status==="warn"||r.code==="WARN"||isProbeSlowMs(r.id,r.ms)));
    const row=mkEl("div","probe-row");
    const lbl=mkEl("div","probe-lbl");
    lbl.appendChild(mkEl("span","dot "+(!r.ok?"off":(isWarn?"warn":"on"))));
    lbl.appendChild(mkEl("span","",r.label||r.id));
    const ms=mkEl("div","probe-ms",isNumVal(r.ms)?Number(r.ms).toFixed(1)+" мс":"—");
    ms.style.color=!r.ok?"var(--err)":(isWarn?"var(--warn)":"var(--ok)");
    const det=mkEl("div","probe-detail",r.detail||(r.ok?"OK":"Сбой"));
    const bar=mkEl("div","probe-bar");
    const bf=mkEl("div","");
    const hasMs=isNumVal(r.ms);
    const pct=hasMs?Math.max(8,Math.min(100,(Number(r.ms)/maxMs)*100)):0;
    bf.style.width=pct.toFixed(1)+"%";
    bf.style.background=!r.ok?"var(--grad-err)":(isWarn?"var(--grad-warn)":"var(--grad-ok)");
    bar.appendChild(bf);
    row.appendChild(lbl);
    row.appendChild(ms);
    row.appendChild(det);
    row.appendChild(bar);
    box.appendChild(row);
  }
}

let agPauseUntil=0,agTimerIv=null;
function fmtCountdown(sec){
  const s=Math.max(0,Math.floor(sec));
  const m=Math.floor(s/60),r=s%60;
  return String(m).padStart(2,"0")+":"+String(r).padStart(2,"0");
}
function updateAgTimerUi(){
  const el=document.getElementById("agtimer");
  const resBtn=document.getElementById("agresbtn");
  const badge=document.getElementById("agbadge");
  const now=Date.now()/1000;
  const rem=agPauseUntil-now;
  if(rem>0){
    const txt="осталось "+fmtCountdown(rem);
    if(el)el.textContent=txt;
    if(resBtn)resBtn.disabled=false;
    if(badge){badge.className="badge";badge.textContent=fmtCountdown(rem)}
  }else{
    if(agTimerIv){clearInterval(agTimerIv);agTimerIv=null;}
    if(el)el.textContent="";
    if(agPauseUntil>0){
      agPauseUntil=0;
      u();
    }
    const agPaused=!!(lastApiData&&lastApiData.ag==="Пауза");
    if(resBtn)resBtn.disabled=isHttpDemo()||!agPaused;
    if(badge){badge.className="";badge.textContent=""}
  }
}
function ensureAgTimerLoop(){
  updateAgTimerUi();
  if(agPauseUntil>Date.now()/1000){
    if(!agTimerIv)agTimerIv=setInterval(updateAgTimerUi,1000);
  }else if(agTimerIv){
    clearInterval(agTimerIv);
    agTimerIv=null;
  }
}

const pendingBypassMacs=new Set();
let busyXall=false,busyP2p=false,busyProbe=false;
let lastDevicesSig="",lastSvcsSig="";
let allDevices=[],devFilter="all",devQuery="";
function resetDeviceFilters(){
  devQuery="";
  devFilter="all";
  const inp=document.getElementById("devsearch");
  if(inp)inp.value="";
  document.querySelectorAll("#devflt button").forEach(x=>x.classList.toggle("active",(x.dataset.flt||"all")==="all"));
  renderDevices();
}
function deviceRowKey(d){
  if(d.mac)return "m:"+d.mac;
  return "i:"+(d.ip||"")+"|"+(d.name||"");
}
function buildDeviceRow(d,demo){
  const key=deviceRowKey(d);
  const row=mkEl("div","dev-row");
  row.setAttribute("data-key",key);
  if(d.mac)row.setAttribute("data-mac",d.mac);
  const main=mkEl("div","dev-main");
  const dot=mkEl("span","dot "+(d.online?"on":"stale"));
  dot.setAttribute("data-role","dot");
  main.appendChild(dot);
  const txt=mkEl("div","dev-txt");
  const nm=mkEl("div","dev-name");
  const nmSpan=mkEl("span","",d.name||"Устройство");
  nmSpan.setAttribute("data-role","name");
  nm.appendChild(nmSpan);
  const gwB=mkEl("span","badge gw","Шлюз");
  gwB.setAttribute("data-role","gw");
  gwB.style.display=d.is_gw?"":"none";
  nm.appendChild(gwB);
  const bypB=mkEl("span","badge","Мимо VPN");
  bypB.setAttribute("data-role","byp");
  bypB.style.display=d.bypass?"":"none";
  nm.appendChild(bypB);
  const chips=mkEl("div","dev-chips");
  chips.setAttribute("data-role","chips");
  txt.appendChild(nm);
  txt.appendChild(chips);
  main.appendChild(txt);
  row.appendChild(main);
  const swWrap=mkEl("div","sw-wrap");
  swWrap.setAttribute("data-role","sw-wrap");
  row.appendChild(swWrap);
  updateDeviceRow(row,d,demo);
  return row;
}
function updateDeviceRow(row,d,demo){
  const dot=row.querySelector('[data-role="dot"]');
  if(dot)dot.className="dot "+(d.online?"on":"stale");
  const nmSpan=row.querySelector('[data-role="name"]');
  if(nmSpan)nmSpan.textContent=d.name||"Устройство";
  const gwB=row.querySelector('[data-role="gw"]');
  if(gwB)gwB.style.display=d.is_gw?"":"none";
  const bypB=row.querySelector('[data-role="byp"]');
  if(bypB)bypB.style.display=d.bypass?"":"none";
  const chips=row.querySelector('[data-role="chips"]');
  if(chips){
    const cSig=(d.ip||"")+"|"+(d.mac||"");
    if(chips.getAttribute("data-csig")!==cSig){
      chips.setAttribute("data-csig",cSig);
      chips.textContent="";
      if(d.ip){
        const ic=mkEl("button","copy-chip",d.ip);
        ic.type="button";
        ic.title="Нажмите, чтобы скопировать IP";
        ic.onclick=()=>copyText(d.ip,d.ip);
        chips.appendChild(ic);
      }
      if(d.mac){
        const mc=mkEl("button","copy-chip",d.mac);
        mc.type="button";
        mc.title="Нажмите, чтобы скопировать MAC";
        mc.onclick=()=>copyText(d.mac,d.mac);
        chips.appendChild(mc);
      }
    }
  }
  const swWrap=row.querySelector('[data-role="sw-wrap"]');
  if(swWrap){
    const isPending=!!(d.mac&&pendingBypassMacs.has(d.mac));
    if(demo){
      swWrap.setAttribute("data-mode","demo");
      swWrap.textContent="";
      swWrap.appendChild(mkEl("span",d.bypass?"badge":"badge ok",d.bypass?"Мимо":"VPN"));
    }else if(d.mac){
      const canDisableOnly=(d.is_gw&&!d.bypass);
      let sw=swWrap.querySelector(".sw");
      let lbl=swWrap.querySelector(".sw-lbl");
      if(swWrap.getAttribute("data-mode")!=="sw"||!sw||!lbl){
        swWrap.setAttribute("data-mode","sw");
        swWrap.textContent="";
        lbl=mkEl("span","sw-lbl","");
        sw=mkEl("button","sw");
        sw.type="button";
        sw.setAttribute("role","switch");
        swWrap.appendChild(lbl);
        swWrap.appendChild(sw);
      }
      lbl.textContent=d.is_gw&&d.bypass?"Снять":(d.bypass?"Мимо":"VPN");
      sw.setAttribute("data-mac",d.mac);
      sw.setAttribute("aria-checked",d.bypass?"true":"false");
      sw.setAttribute("aria-label","Мимо VPN для "+(d.name||d.ip||"устройства"));
      sw.disabled=canDisableOnly||isPending;
      sw.title=canDisableOnly?"Шлюз по умолчанию защищён от обхода VPN":"";
      sw.onclick=canDisableOnly?null:()=>toggleBypass(d.mac,sw,sw.getAttribute("aria-checked")!=="true",!!d.is_gw);
    }else{
      swWrap.setAttribute("data-mode","none");
      swWrap.textContent="";
    }
  }
}
function renderDevices(devs){
  if(Array.isArray(devs))allDevices=devs;
  const box=document.getElementById("devlist"),cnt=document.getElementById("devcnt");
  if(!box)return;
  const demo=isHttpDemo();
  const q=devQuery.trim().toLowerCase();
  const filtered=allDevices.filter(d=>{
    if(devFilter==="online"&&!d.online)return false;
    if(devFilter==="bypass"&&!d.bypass)return false;
    if(q){
      const hay=((d.name||"")+" "+(d.ip||"")+" "+(d.mac||"")).toLowerCase();
      if(!hay.includes(q))return false;
    }
    return true;
  });
  const pendingKey=Array.from(pendingBypassMacs).sort().join(",");
  const sig=[
    demo?"1":"0",
    devFilter,
    q,
    pendingKey,
    allDevices.length,
    filtered.map(d=>deviceRowKey(d)+"\t"+(d.name||"")+"\t"+(d.ip||"")+"\t"+(d.online?1:0)+"\t"+(d.bypass?1:0)+"\t"+(d.is_gw?1:0)).join("\n")
  ].join("|");
  if(cnt)cnt.textContent=filtered.length+" / "+allDevices.length;
  if(sig===lastDevicesSig)return;
  lastDevicesSig=sig;
  if(!filtered.length){
    box.textContent="";
    if(allDevices.length){
      const wrap=mkEl("div","empty-row");
      wrap.appendChild(mkEl("div","sub","По фильтру ничего не найдено"));
      const rstBtn=mkEl("button","mini-btn","Сбросить фильтр");
      rstBtn.type="button";
      rstBtn.addEventListener("click",resetDeviceFilters);
      wrap.appendChild(rstBtn);
      box.appendChild(wrap);
    }else{
      box.appendChild(mkEl("div","sub","Устройств нет"));
    }
    return;
  }
  const existingByKey=new Map();
  for(const ch of Array.from(box.children)){
    const k=ch.getAttribute&&ch.getAttribute("data-key");
    if(k)existingByKey.set(k,ch);
  }
  if(existingByKey.size===0)box.textContent="";
  const keepKeys=new Set();
  for(let i=0;i<filtered.length;i++){
    const d=filtered[i];
    const k=deviceRowKey(d);
    keepKeys.add(k);
    let row=existingByKey.get(k);
    if(row){
      updateDeviceRow(row,d,demo);
    }else{
      row=buildDeviceRow(d,demo);
    }
    const curAt=box.children[i];
    if(curAt!==row)box.insertBefore(row,curAt||null);
  }
  for(const ch of Array.from(box.children)){
    const k=ch.getAttribute&&ch.getAttribute("data-key");
    if(!k||!keepKeys.has(k))box.removeChild(ch);
  }
}

async function toggleBypass(mac,btn,nextVal,isGw){
  if(isHttpDemo())return;
  if(isGw&&nextVal){
    toast("Нельзя включить обход для шлюза","err");
    return;
  }
  if(pendingBypassMacs.has(mac))return;
  const p=await getPin();
  if(!p)return;
  pendingBypassMacs.add(mac);
  btn.disabled=true;
  try{
    const r=await fetchWithTimeout("/bypass",{
      method:"POST",
      headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
      body:JSON.stringify({mac:mac,enable:nextVal})
    },12000);
    if(r.status===401){clearStoredPin();toast("Неверный PIN","err");return}
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d){
      btn.setAttribute("aria-checked",d.bypass?"true":"false");
      const txt=(d.bypass?"Мимо VPN: ":"Через VPN: ")+mac;
      toast(txt,"ok");
      u();
    }else{
      const err=(d&&d.info)?d.info:"Ошибка переключения";
      toast(err,(r.status===409||r.status===429)?"warn":"err");
    }
  }catch(_){
    toast("Сбой сети","err");
  }finally{
    pendingBypassMacs.delete(mac);
    lastDevicesSig="";
    renderDevices();
  }
}

const SVC_LIST=[
  ["wg-quick@wg0","WireGuard (wg0)"],
  ["AdGuardHome","AdGuard"],
  ["xray-ai","Xray"],
  ["tg-bot","Telegram-бот"],
  ["pi-dash","Веб-панель"],
  ["tailscaled","Tailscale"]
];

function setLimBadge(el,txt,limited,okTxt){
  el.textContent="";
  el.appendChild(document.createTextNode(txt));
  if(limited){
    el.appendChild(mkEl("span","badge","лимит"));
  }else if(okTxt){
    el.appendChild(mkEl("span","badge ok",okTxt));
  }
}

let lastWgProfilesKey="";
function renderWgProfiles(active,profiles){
  const wrap=document.getElementById("wgprofwrap");
  if(!wrap)return;
  if(isHttpDemo()){wrap.style.display="none";wrap.textContent="";lastWgProfilesKey="";return}
  const list=Array.isArray(profiles)?profiles.filter(x=>typeof x==="string"&&x):[];
  const act=typeof active==="string"?active:"";
  const key=act+"|"+list.join(",");
  if(key===lastWgProfilesKey)return;
  lastWgProfilesKey=key;
  wrap.textContent="";
  if(!list.length){
    wrap.style.display="none";
    return;
  }
  wrap.style.display="flex";
  if(list.length===1){
    wrap.appendChild(mkEl("span","badge ok","Профиль: "+(act||list[0])));
    return;
  }
  const lbl=mkEl("span","sub","Профиль:");
  lbl.style.margin="0";
  const sel=mkEl("select","wgprof-sel");
  sel.id="wgprofsel";
  sel.setAttribute("aria-label","Профиль WireGuard");
  for(const name of list){
    const opt=mkEl("option","",name);
    opt.value=name;
    if(name===act)opt.selected=true;
    sel.appendChild(opt);
  }
  sel.onchange=()=>switchWgProfile(sel.value,sel,act);
  wrap.appendChild(lbl);
  wrap.appendChild(sel);
}

async function switchWgProfile(name,selEl,prevActive){
  if(isHttpDemo()){if(selEl)selEl.value=prevActive;return}
  if(!name||name===prevActive)return;
  const okConf=await openConfirmModal({
    title:"Сменить профиль WireGuard?",
    text:"Переключить WireGuard на профиль «"+name+"»? Туннель кратковременно переподключится.",
    confirmLabel:"Переключить",
    tone:"warn"
  });
  if(!okConf){
    if(selEl)selEl.value=prevActive;
    return;
  }
  const p=await getPin();
  if(!p){if(selEl)selEl.value=prevActive;return}
  if(selEl)selEl.disabled=true;
  try{
    const r=await fetchWithTimeout("/wg_profile",{
      method:"POST",
      headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
      body:JSON.stringify({name:name})
    },95000);
    if(r.status===401){clearStoredPin();if(selEl)selEl.value=prevActive;toast("Неверный PIN","err");return}
    let d=null;try{d=await r.json()}catch(_){}
    if(r.ok&&d&&d.ok){
      lastWgProfilesKey="";
      toast((d&&d.info)||("Профиль: "+name),"ok");
      u();
    }else{
      if(selEl)selEl.value=prevActive;
      toast((d&&d.info)||("Ошибка переключения ("+r.status+")"),"err");
    }
  }catch(_){
    if(selEl)selEl.value=prevActive;
    toast("Сбой сети при смене профиля","err");
  }finally{
    if(selEl)selEl.disabled=false;
  }
}

async function loadNetTop(btn){
  const box=document.getElementById("nettoplist");
  if(!box)return;
  if(isHttpDemo()){box.textContent="";box.appendChild(mkEl("div","sub","Доступно только по HTTPS (:443)."));return}
  const p=await getPin();
  if(!p)return;
  if(btn)btn.disabled=true;
  box.textContent="";
  box.appendChild(mkEl("div","sub","Загружаю топ..."));
  try{
    const r=await fetchWithTimeout("/api/net_top",{
      method:"POST",
      headers:{"X-Auth-Token":p,"Content-Type":"application/json"},
      body:"{}"
    },10000);
    if(r.status===401){clearStoredPin();box.textContent="";box.appendChild(mkEl("div","sub","Неверный PIN."));return}
    let d=null;try{d=await r.json()}catch(_){}
    if(r.status===403){
      box.textContent="";
      box.appendChild(mkEl("div","sub",(d&&d.error==="HTTPS Required")?"Доступно только по HTTPS (:443).":((d&&d.info)||"Доступ запрещён.")));
      return;
    }
    if(!r.ok||!d||!d.ok){
      box.textContent="";
      box.appendChild(mkEl("div","sub",(d&&d.info)||("Ошибка HTTP "+r.status)));
      return;
    }
    const items=Array.isArray(d.items)?d.items:[];
    box.textContent="";
    if(!items.length){
      box.appendChild(mkEl("div","sub","Активных LAN-сессий не обнаружено."));
      return;
    }
    for(const it of items){
      const row=mkEl("div","nettop-row");
      const left=mkEl("div","dev-name");
      left.appendChild(mkEl("span","",it.name||it.ip||"?"));
      if(it.ip&&it.name!==it.ip){
        const ic=mkEl("button","copy-chip",it.ip);
        ic.type="button";
        ic.title="Нажмите, чтобы скопировать IP";
        ic.onclick=()=>copyText(it.ip,it.ip);
        left.appendChild(ic);
      }
      if(it.bypass)left.appendChild(mkEl("span","badge","Мимо VPN"));
      const stats=mkEl("div","nettop-stats");
      stats.appendChild(mkEl("span","","Всего: "+(it.total||0)));
      stats.appendChild(mkEl("span","","TCP: "+(it.tcp||0)));
      stats.appendChild(mkEl("span","","UDP: "+(it.udp||0)));
      stats.appendChild(mkEl("span","","Прочие UDP: "+(it.nonstd||0)));
      if((it.p2p||0)>0)stats.appendChild(mkEl("span","nettop-p2p","P2P: "+it.p2p));
      row.appendChild(left);
      row.appendChild(stats);
      box.appendChild(row);
    }
  }catch(_){
    box.textContent="";
    box.appendChild(mkEl("div","sub","Сбой сети при загрузке топа."));
  }finally{
    if(btn)btn.disabled=false;
  }
}

function fmtWgHandshake(raw){
  const s=String(raw||"").trim();
  if(!s||s==="нет"||s.toLowerCase()==="(none)"||s.toLowerCase()==="none")return "нет данных";
  if(s.toLowerCase()==="now")return "только что";
  let out=s.replace(/\s+ago$/i,"");
  out=out.replace(/(\d+)\s+years?/ig,"$1г")
    .replace(/(\d+)\s+months?/ig,"$1мес")
    .replace(/(\d+)\s+weeks?/ig,"$1нед")
    .replace(/(\d+)\s+days?/ig,"$1д")
    .replace(/(\d+)\s+hours?/ig,"$1ч")
    .replace(/(\d+)\s+minutes?/ig,"$1м")
    .replace(/(\d+)\s+seconds?/ig,"$1с")
    .replace(/,\s*/g," ")
    .trim();
  return out.endsWith("назад")?out:out+" назад";
}
function fmtWgBytesRu(raw){
  const s=String(raw||"").trim();
  if(!s)return "0 Б";
  return s.replace(/\bPiB\b/g,"ПБ").replace(/\bTiB\b/g,"ТБ").replace(/\bGiB\b/g,"ГБ")
    .replace(/\bMiB\b/g,"МБ").replace(/\bKiB\b/g,"КБ")
    .replace(/\bPB\b/g,"ПБ").replace(/\bTB\b/g,"ТБ").replace(/\bGB\b/g,"ГБ")
    .replace(/\bMB\b/g,"МБ").replace(/\bKB\b/g,"КБ").replace(/\bB\b/g,"Б");
}
function truncRemark(val,maxLen){
  const s=String(val||"").trim();
  const lim=maxLen||28;
  if(s.length<=lim)return s;
  return s.slice(0,Math.max(1,lim-1))+"…";
}
function getPextLabel(d){
  const src=d&&d.pext_src;
  if(src==="wg0")return "Внешний (wg0)";
  if(src==="xray")return "Интернет (Xray)";
  if(src==="direct")return "Интернет (прямой)";
  if(d&&d.xray_all)return "Интернет (Xray)";
  if(d&&d.wg_info&&d.wg_info.active)return "Внешний (wg0)";
  return "Внешний";
}
function renderGateway(d){
  const demo=isHttpDemo();
  const wg=d.wg_info||{};
  const wgs=document.getElementById("wgs");
  const wgdot=document.getElementById("wgdot");
  wgs.textContent=wg.active?"Активен":"Остановлен";
  wgs.style.color=wg.active?"var(--ok)":"var(--err)";
  if(wgdot)wgdot.className="dot "+(wg.active?"on":"off");
  document.getElementById("wgh").textContent="Связь с VPN: "+fmtWgHandshake(wg.handshake);
  document.getElementById("wgt").textContent="↓ "+fmtWgBytesRu(wg.rx_total||"0 B")+" · ↑ "+fmtWgBytesRu(wg.tx_total||"0 B");
  renderWgProfiles(d.wg_profile,d.wg_profiles);

  const p2pb=document.getElementById("p2pbtn");
  if(p2pb&&!busyP2p){
    const p2pOn=!!d.p2p_block;
    p2pb.className="actbtn wide "+(p2pOn?"p2p-on":"xall-off");
    p2pb.textContent="Блок торрентов: "+(p2pOn?"ВКЛ":"ВЫКЛ");
  }

  const xall=!!d.xray_all,xauto=!!d.xray_all_auto;
  const modeLabel=xall?(xauto?"Всё через Xray · авто":"Всё через Xray"):"Штатный (WG)";
  const modeShort=xall?(xauto?"Xray · авто":"Xray"):"WG";
  const pill=document.getElementById("modepill");
  if(pill){
    pill.textContent="";
    pill.appendChild(mkEl("span","mp-full",modeLabel));
    pill.appendChild(mkEl("span","mp-short",modeShort));
    pill.appendChild(makeIcon([["polyline",{points:"6 9 12 15 18 9"}]],"ico mp-chev"));
    pill.className="mode-pill"+(xall?" xall":"")+(demo?" demo-live":"");
    pill.setAttribute("aria-label",modeLabel);
    if(!busyXall)pill.disabled=demo;
  }
  const nm=document.getElementById("netmode");
  if(nm){
    nm.textContent=modeLabel;
    nm.className="badge "+(xall?"":"ok");
    nm.style.marginLeft="0";
  }
  const sysm=document.getElementById("sysmode");
  if(sysm)sysm.textContent=modeLabel;
  const xb=document.getElementById("xallbtn");
  if(xb&&!busyXall){
    xb.className="actbtn wide "+(xall?"xall-on":"xall-off");
    xb.textContent=xall?(xauto?"Всё через Xray · авто (вернуть WG)":"Всё через Xray (вернуть WG)"):"Всё через Xray: ВЫКЛ";
  }

  const ai=d.ai||{};
  const aidot=document.getElementById("aidot");
  if(aidot)aidot.className="dot "+(ai.node?"on":"stale");
  const aiModeTxt=ai.mode==="best"?"Найденный":((!ai.mode||ai.mode==="unknown")?"не настроен":ai.mode);
  document.getElementById("aim").textContent="Режим: "+aiModeTxt;
  const ainEl=document.getElementById("ain");
  const aiNodeFull=String(ai.node||"").trim();
  ainEl.title=aiNodeFull;
  setLimBadge(ainEl,"Узел: "+(aiNodeFull?truncRemark(aiNodeFull,28):"—"),!!ai.limited);

  const svcs=d.services||{};
  const fast=d.fast;
  const fastdot=document.getElementById("fastdot");
  const fastReady=!!(fast&&fast.exists===true&&fast.remark);
  const fastActive=fastReady&&!!svcs["xray-ai"];
  if(fastdot)fastdot.className="dot "+(fastActive?"on":(fastReady?"off":"stale"));
  const fastn=document.getElementById("fastn"),fasts=document.getElementById("fasts");
  if(fastReady){
    const fastFull=String(fast.remark).trim();
    fastn.title=fastFull;
    setLimBadge(fastn,truncRemark(fastFull,28),!!fast.limited,fast.no_yt_ads?"без рекл. YT":"");
    const parts=[];
    if(isNumVal(fast.mbps))parts.push(Number(fast.mbps).toFixed(1)+" Мбит/с");
    if(isNumVal(fast.ms))parts.push(Math.round(Number(fast.ms))+" мс");
    fasts.textContent=parts.length?parts.join(" · "):"—";
  }else{
    fastn.title="";
    fastn.textContent="не выбран (используется ИИ-узел)";
    fasts.textContent="—";
  }

  const tg=d.tg||{};
  const tgdot=document.getElementById("tgdot");
  if(tgdot)tgdot.className="dot "+((tg.mode==="wg0"||(tg.nodes&&tg.nodes.length))?"on":"stale");
  document.getElementById("tgm").textContent="Режим: "+(tg.mode==="wg0"?"Напрямую (wg0)":"Xray");
  const tgn=document.getElementById("tgn");
  const tgNodesArr=Array.isArray(tg.nodes)?tg.nodes.map(x=>String(x||"").trim()).filter(Boolean):[];
  const tgListFull=tgNodesArr.join(", ");
  const tgListShort=tgNodesArr.length?tgNodesArr.map(x=>truncRemark(x,18)).join(", "):"—";
  tgn.title=tg.mode==="wg0"?"":tgListFull;
  if(tg.mode==="wg0")setLimBadge(tgn,"Канал: wg0 напрямую",false);
  else setLimBadge(tgn,"Узлы: "+tgListShort,!!tg.limited);

  const svcsSig=(demo?"1":"0")+"|"+SVC_LIST.map(([unit])=>svcs[unit]?"1":"0").join("");
  if(svcsSig!==lastSvcsSig){
    lastSvcsSig=svcsSig;
    const sc=document.getElementById("svcs");
    sc.textContent="";
    for(const [unit,lbl] of SVC_LIST){
      const item=demo?mkEl("span","svc"):mkEl("button","svc svc-btn");
      if(!demo){
        item.type="button";
        item.title="Открыть журнал службы "+lbl;
        item.onclick=()=>{
          setTab("system");
          setLogUnit(unit,true);
        };
      }
      item.appendChild(mkEl("span","dot "+(svcs[unit]?"on":"off")));
      item.appendChild(document.createTextNode(lbl));
      sc.appendChild(item);
    }
  }
  const pextLeg=document.getElementById("pextleg");
  if(pextLeg){
    pextLeg.textContent=getPextLabel(d);
  }
}

let histPts=[],histStep=30,curRange="1h",histCtrl=null;
const RANGE_LBL={"15m":"15 мин","1h":"1 ч","6h":"6 ч","24h":"24 ч"};
let hiddenSeries={h:{},s:{},p:{}};
let selIdx={h:-1,s:-1,p:-1};

function slicedPts(){
  return histPts;
}
function fmtStepLbl(sec){
  const s=Number(sec)||30;
  return s>=60?Math.round(s/60)+" мин":s+" с";
}
function fmtChartWindowMeta(pts,stepSec){
  const n=pts.length;
  const rngTxt=RANGE_LBL[curRange]||curRange;
  const stepTxt=fmtStepLbl(stepSec);
  if(n<2)return rngTxt+" · "+n+" т. (шаг "+stepTxt+")";
  const spanSec=Math.max(0,(Number(pts[n-1].ts)||0)-(Number(pts[0].ts)||0));
  const actualStep=spanSec>0?Math.max(1,Math.round(spanSec/(n-1))):(Number(stepSec)||30);
  const targetSec={"15m":900,"1h":3600,"6h":21600,"24h":86400}[curRange]||3600;
  const cold=(spanSec>0&&spanSec<targetSec*0.7);
  if(cold){
    const winTxt=spanSec>=3600?(spanSec/3600).toFixed(1)+" ч":(spanSec>=60?Math.round(spanSec/60)+" мин":Math.round(spanSec)+" с");
    return "окно "+winTxt+" · "+n+" т. (шаг ~"+fmtStepLbl(actualStep)+")";
  }
  return rngTxt+" · "+n+" т. ("+stepTxt+")";
}
function setRange(rng){
  const norm=(rng==="15m"||rng==="1h"||rng==="6h"||rng==="24h")?rng:"1h";
  curRange=norm;
  selIdx={h:-1,s:-1,p:-1};
  document.querySelectorAll("[data-win] button").forEach(x=>x.classList.toggle("active",x.dataset.r===norm));
  uh(true);
}
function fmtTs(ts){
  const d=new Date(ts*1000);
  return String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0");
}
function isNumVal(v){
  return v!==null&&v!==undefined&&v!==""&&typeof v!=="boolean"&&Number.isFinite(Number(v));
}
function ensureGrad(svg,id,color,topOp){
  let defs=svg.querySelector("defs");
  if(!defs){defs=svgEl("defs");svg.insertBefore(defs,svg.firstChild)}
  const g=svgEl("linearGradient",{id:id,x1:"0",y1:"0",x2:"0",y2:"1"});
  g.appendChild(svgEl("stop",{offset:"0%","stop-color":color,"stop-opacity":String(topOp)}));
  g.appendChild(svgEl("stop",{offset:"100%","stop-color":color,"stop-opacity":"0"}));
  defs.appendChild(g);
  return "url(#"+id+")";
}
function drawAreaSegs(svg,segs,B,gradUrl){
  for(const seg of segs){
    if(seg.length>=2){
      const x0=seg[0].split(",")[0];
      const x1=seg[seg.length-1].split(",")[0];
      svg.appendChild(svgEl("polygon",{points:x0+","+B+" "+seg.join(" ")+" "+x1+","+B,fill:gradUrl,stroke:"none"}));
    }
  }
}
function makeGlowDot(g,id,color,ring,r){
  g.appendChild(svgEl("circle",{id:id+"h",cx:0,cy:0,r:r+3.5,fill:color,opacity:0.22,visibility:"hidden"}));
  g.appendChild(svgEl("circle",{id:id,cx:0,cy:0,r:r,fill:color,stroke:ring,"stroke-width":1.4}));
}
function setGlowDot(cur,id,vis,x,y){
  const dot=cur.querySelector("#"+id),halo=cur.querySelector("#"+id+"h");
  if(vis){
    if(dot){dot.setAttribute("visibility","visible");dot.setAttribute("cx",x);dot.setAttribute("cy",y)}
    if(halo){halo.setAttribute("visibility","visible");halo.setAttribute("cx",x);halo.setAttribute("cy",y)}
  }else{
    if(dot)dot.setAttribute("visibility","hidden");
    if(halo)halo.setAttribute("visibility","hidden");
  }
}
function drawSegs(svg,segs,color,w,dash){
  for(const seg of segs){
    if(seg.length>=2){
      const attrs={points:seg.join(" "),fill:"none",stroke:color,"stroke-width":w,"stroke-linejoin":"round","stroke-linecap":"round"};
      if(dash)attrs["stroke-dasharray"]=dash;
      svg.appendChild(svgEl("polyline",attrs));
    }else if(seg.length===1){
      const [cx,cy]=seg[0].split(",");
      svg.appendChild(svgEl("circle",{cx:cx,cy:cy,r:2.6,fill:color}));
    }
  }
}
function addTimeLabels(svg,pts,xs){
  const n=pts.length;
  if(n<2)return;
  const y=176,fill=cssVar("--axis-txt");
  if(n===2){
    svg.appendChild(svgEl("text",{x:xs[0],y:y,"text-anchor":"start",fill:fill,"font-size":10},fmtTs(pts[0].ts)));
    svg.appendChild(svgEl("text",{x:xs[1],y:y,"text-anchor":"end",fill:fill,"font-size":10},fmtTs(pts[1].ts)));
    return;
  }
  const idxs=[0,Math.floor((n-1)/2),n-1],anchors=["start","middle","end"];
  for(let k=0;k<3;k++){
    const idx=idxs[k];
    svg.appendChild(svgEl("text",{x:xs[idx],y:y,"text-anchor":anchors[k],fill:fill,"font-size":10},fmtTs(pts[idx].ts)));
  }
}
function buildSeries(pts,L,W,T,H,key,yMin,yMax){
  const n=pts.length,arr=[],segs=[],span=Math.max(1e-6,yMax-yMin);
  let cur=[];
  for(let i=0;i<n;i++){
    const x=L+(W*i)/(n-1),v=pts[i][key];
    if(isNumVal(v)){
      const clamped=Math.min(yMax,Math.max(yMin,Number(v)));
      const y=T+H*(1-(clamped-yMin)/span);
      arr.push(y);cur.push(x.toFixed(1)+","+y.toFixed(1));
    }else{
      arr.push(null);if(cur.length){segs.push(cur);cur=[]}
    }
  }
  if(cur.length)segs.push(cur);
  return {ys:arr,segs:segs};
}

function updateChartTip(idx,isManual){
  const tip=document.getElementById("htip"),cur=document.getElementById("hcur");
  const pts=slicedPts("h");
  if(!pts.length){tip.textContent="Нет данных";return}
  if(isManual===true){
    if(idx<0||idx>=pts.length)idx=pts.length-1;
    selIdx.h=idx;
  }else{
    idx=(selIdx.h>=0&&selIdx.h<pts.length)?selIdx.h:(pts.length-1);
  }
  const p=pts[idx];
  tip.textContent=fmtTs(p.ts)+" · T: "+(isNumVal(p.temp)?Number(p.temp).toFixed(1)+"°C":"н/д")+" · CPU: "+(isNumVal(p.cpu)?Number(p.cpu).toFixed(1)+"%":"н/д")+" · RAM: "+(isNumVal(p.ram)?Number(p.ram).toFixed(1)+"%":"н/д");
  if(cur&&pts.length>=2){
    const x=cur._xs[idx];cur.setAttribute("visibility","visible");
    const ln=cur.querySelector("line");ln.setAttribute("x1",x);ln.setAttribute("x2",x);
    for(const [id,arr,k] of [["hcdot",cur._yCpu,"cpu"],["hrdot",cur._yRam,"ram"],["htdot",cur._yTmp,"temp"]]){
      setGlowDot(cur,id,!hiddenSeries.h[k]&&arr&&arr[idx]!==null&&arr[idx]!==undefined,x,arr&&arr[idx]);
    }
  }
}

function renderHistory(){
  const svg=document.getElementById("hchart"),hs=document.getElementById("hs");
  if(!svg||!hs)return;
  svg.textContent="";
  const pts=slicedPts("h");
  const n=pts.length;
  if(n===0){hs.textContent="Собираем историю... (точек: 0)"}
  else{
    const cpuPk=Math.max(...pts.map(p=>Number(p.cpu)||0));
    const rams=pts.map(p=>p.ram).filter(isNumVal).map(Number);
    const temps=pts.map(p=>p.temp).filter(isNumVal).map(Number);
    hs.textContent=(n<2?"Собираем... · ":"")+"CPU пик: "+cpuPk.toFixed(0)+"% · RAM пик: "+(rams.length?Math.max(...rams).toFixed(1)+"%":"--")+" · Темп. пик: "+(temps.length?Math.max(...temps).toFixed(1)+" °C":"--")+" · "+fmtChartWindowMeta(pts,histStep);
  }
  const L=36,R=564,T=12,B=158,W=R-L,H=B-T;
  const tempsAll=pts.map(p=>p.temp).filter(isNumVal).map(Number);
  const tMin=tempsAll.length?Math.min(30,Math.floor(Math.min(...tempsAll)/5)*5):30;
  let tMax=tempsAll.length?Math.max(80,Math.ceil(Math.max(...tempsAll)/5)*5):80;
  if(tMax<=tMin)tMax=tMin+50;
  const gCol=cssVar("--grid-line"),axCol=cssVar("--axis-txt"),cTemp=cssVar("--orange"),cCpu=cssVar("--accent"),cRam=cssVar("--purple"),cWarn=cssVar("--warn");
  for(let i=0;i<=4;i++){
    const y=T+H*i/4;
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:gCol,"stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-5,y:y+4,"text-anchor":"end",fill:cTemp,"font-size":10},Math.round(tMax-(tMax-tMin)*i/4)+"°"));
    svg.appendChild(svgEl("text",{x:R+5,y:y+4,"text-anchor":"start",fill:axCol,"font-size":10},Math.round(100-i*25)+"%"));
  }
  const y60=T+H*(1-(60-tMin)/(tMax-tMin));
  if(y60>=T&&y60<=B){
    svg.appendChild(svgEl("line",{x1:L,y1:y60,x2:R,y2:y60,stroke:cWarn,"stroke-width":1,"stroke-dasharray":"4 3",opacity:0.75}));
    svg.appendChild(svgEl("text",{x:L+4,y:Math.max(T+10,y60-3),fill:cWarn,"font-size":10},"60°C"));
  }
  if(n<2){
    svg.appendChild(svgEl("text",{x:300,y:88,"text-anchor":"middle",fill:axCol,"font-size":13},"Собираем историю..."));
    if(n===1)updateChartTip(0);
    return;
  }
  const xs=pts.map((_,i)=>L+(W*i)/(n-1));
  const sCpu=buildSeries(pts,L,W,T,H,"cpu",0,100);
  const sRam=buildSeries(pts,L,W,T,H,"ram",0,100);
  const sTmp=buildSeries(pts,L,W,T,H,"temp",tMin,tMax);
  const areaOp=Number(cssVar("--area-op"))||0.2;
  if(!hiddenSeries.h.cpu){
    drawAreaSegs(svg,sCpu.segs,B,ensureGrad(svg,"hg-cpu",cCpu,areaOp));
    drawSegs(svg,sCpu.segs,cCpu,2);
  }
  if(!hiddenSeries.h.ram){
    drawAreaSegs(svg,sRam.segs,B,ensureGrad(svg,"hg-ram",cRam,areaOp*0.72));
    drawSegs(svg,sRam.segs,cRam,2);
  }
  if(!hiddenSeries.h.temp){
    drawAreaSegs(svg,sTmp.segs,B,ensureGrad(svg,"hg-tmp",cTemp,areaOp*0.65));
    drawSegs(svg,sTmp.segs,cTemp,2.2);
  }
  addTimeLabels(svg,pts,xs);
  const g=svgEl("g",{id:"hcur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:cssVar("--crosshair"),"stroke-width":1}));
  const strokeDot=cssVar("--dot-ring");
  makeGlowDot(g,"hcdot",cCpu,strokeDot,3.6);
  makeGlowDot(g,"hrdot",cRam,strokeDot,3.6);
  makeGlowDot(g,"htdot",cTemp,strokeDot,3.8);
  g._xs=xs;g._yCpu=sCpu.ys;g._yRam=sRam.ys;g._yTmp=sTmp.ys;
  svg.appendChild(g);
  updateChartTip(-1,false);
}

function updateSpeedTip(idx,isManual){
  const tip=document.getElementById("stip"),cur=document.getElementById("scur");
  const pts=slicedPts("s");
  if(!pts.length){tip.textContent="Нет данных";return}
  if(isManual===true){
    if(idx<0||idx>=pts.length)idx=pts.length-1;
    selIdx.s=idx;
  }else{
    idx=(selIdx.s>=0&&selIdx.s<pts.length)?selIdx.s:(pts.length-1);
  }
  const p=pts[idx],fv=v=>isNumVal(v)?Number(v).toFixed(2):"н/д";
  tip.textContent=fmtTs(p.ts)+" · LAN "+fv(p.rx)+"↓/"+fv(p.tx)+"↑ · WG "+fv(p.vrx)+"↓/"+fv(p.vtx)+"↑ Мбит/с";
  if(cur&&pts.length>=2){
    const x=cur._xs[idx];cur.setAttribute("visibility","visible");
    const ln=cur.querySelector("line");ln.setAttribute("x1",x);ln.setAttribute("x2",x);
    for(const [id,arr,k] of [["srd",cur._rx,"rx"],["std",cur._tx,"tx"],["svrd",cur._vrx,"vrx"],["svtd",cur._vtx,"vtx"]]){
      setGlowDot(cur,id,!hiddenSeries.s[k]&&arr&&arr[idx]!==null&&arr[idx]!==undefined,x,arr&&arr[idx]);
    }
  }
}

function renderSpeedChart(){
  const svg=document.getElementById("schart"),ss=document.getElementById("ss");
  if(!svg)return;
  svg.textContent="";
  const pts=slicedPts("s");
  if(ss){
    if(!pts.length){ss.textContent="Ожидание замеров..."}
    else{
      const rxs=pts.map(p=>p.rx).filter(isNumVal).map(Number);
      const txs=pts.map(p=>p.tx).filter(isNumVal).map(Number);
      const pkRx=rxs.length?Math.max(...rxs).toFixed(1):"0.0";
      const pkTx=txs.length?Math.max(...txs).toFixed(1):"0.0";
      ss.textContent=(pts.length<2?"Собираем... · ":"")+"LAN пик: "+pkRx+"↓ / "+pkTx+"↑ Мбит/с · "+fmtChartWindowMeta(pts,histStep);
    }
  }
  const L=42,R=584,T=12,B=158,W=R-L,H=B-T;
  const all=[];
  for(const p of pts)for(const k of ["rx","tx","vrx","vtx"])if(!hiddenSeries.s[k]&&isNumVal(p[k]))all.push(Number(p[k]));
  const rawMax=all.length?Math.max(...all):1;
  const yMax=Math.max(1,rawMax<=5?Math.ceil(rawMax):Math.ceil(rawMax/5)*5);
  const gCol=cssVar("--grid-line"),axCol=cssVar("--axis-txt");
  for(let i=0;i<=4;i++){
    const y=T+H*i/4,val=yMax*(1-i/4);
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:gCol,"stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-5,y:y+4,"text-anchor":"end",fill:axCol,"font-size":10},val>=10?Math.round(val):val.toFixed(1)));
  }
  const n=pts.length;
  if(n<2){svg.appendChild(svgEl("text",{x:300,y:88,"text-anchor":"middle",fill:axCol,"font-size":13},"Собираем скорость..."));if(n===1)updateSpeedTip(0);return}
  const xs=pts.map((_,i)=>L+(W*i)/(n-1));
  const cRx=cssVar("--green-line"),cTx=cssVar("--accent"),cVrx=cssVar("--ok"),cVtx=cssVar("--warn");
  const sRx=buildSeries(pts,L,W,T,H,"rx",0,yMax);
  const sTx=buildSeries(pts,L,W,T,H,"tx",0,yMax);
  const sVrx=buildSeries(pts,L,W,T,H,"vrx",0,yMax);
  const sVtx=buildSeries(pts,L,W,T,H,"vtx",0,yMax);
  const areaOp=Number(cssVar("--area-op"))||0.2;
  if(!hiddenSeries.s.rx){
    drawAreaSegs(svg,sRx.segs,B,ensureGrad(svg,"sg-rx",cRx,areaOp));
    drawSegs(svg,sRx.segs,cRx,2);
  }
  if(!hiddenSeries.s.tx){
    drawAreaSegs(svg,sTx.segs,B,ensureGrad(svg,"sg-tx",cTx,areaOp*0.75));
    drawSegs(svg,sTx.segs,cTx,1.8);
  }
  if(!hiddenSeries.s.vrx)drawSegs(svg,sVrx.segs,cVrx,1.8,"5 3");
  if(!hiddenSeries.s.vtx)drawSegs(svg,sVtx.segs,cVtx,1.8,"5 3");
  addTimeLabels(svg,pts,xs);
  const g=svgEl("g",{id:"scur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:cssVar("--crosshair"),"stroke-width":1}));
  const strokeDot=cssVar("--dot-ring");
  makeGlowDot(g,"srd",cRx,strokeDot,3.4);
  makeGlowDot(g,"std",cTx,strokeDot,3.2);
  makeGlowDot(g,"svrd",cVrx,strokeDot,3.2);
  makeGlowDot(g,"svtd",cVtx,strokeDot,3.2);
  g._xs=xs;g._rx=sRx.ys;g._tx=sTx.ys;g._vrx=sVrx.ys;g._vtx=sVtx.ys;
  svg.appendChild(g);
  updateSpeedTip(-1,false);
}

function updatePingTip(idx,isManual){
  const tip=document.getElementById("ptip"),cur=document.getElementById("pcur");
  const pts=slicedPts("p");
  if(!pts.length){tip.textContent="Нет данных";return}
  if(isManual===true){
    if(idx<0||idx>=pts.length)idx=pts.length-1;
    selIdx.p=idx;
  }else{
    idx=(selIdx.p>=0&&selIdx.p<pts.length)?selIdx.p:(pts.length-1);
  }
  const p=pts[idx];
  const extLbl=getPextLabel(lastApiData);
  tip.textContent=fmtTs(p.ts)+" · Шлюз: "+(isNumVal(p.pgw)?Number(p.pgw).toFixed(1)+" мс":"потеря")+" · "+extLbl+": "+(isNumVal(p.pext)?Number(p.pext).toFixed(1)+" мс":"потеря");
  if(cur&&pts.length>=2){
    const x=cur._xs[idx];cur.setAttribute("visibility","visible");
    const ln=cur.querySelector("line");ln.setAttribute("x1",x);ln.setAttribute("x2",x);
    for(const [id,arr,k] of [["pgdot",cur._gw,"pgw"],["pedot",cur._ext,"pext"]]){
      setGlowDot(cur,id,!hiddenSeries.p[k]&&arr&&arr[idx]!==null&&arr[idx]!==undefined,x,arr&&arr[idx]);
    }
  }
}

function renderPingChart(){
  const svg=document.getElementById("pchart"),ps=document.getElementById("ps");
  if(!svg||!ps)return;
  svg.textContent="";
  const pts=slicedPts("p");
  const gws=pts.map(p=>p.pgw).filter(isNumVal).map(Number);
  const exts=pts.map(p=>p.pext).filter(isNumVal).map(Number);
  const extLbl=getPextLabel(lastApiData);
  if(!pts.length){ps.textContent="Ожидание замеров..."}
  else{
    const avg=a=>(a.reduce((x,y)=>x+y,0)/a.length).toFixed(1)+" мс";
    const gwTxt=gws.length?avg(gws):"100% потерь";
    const extTxt=exts.length?(avg(exts)+" (макс "+Math.max(...exts).toFixed(0)+" мс)"):"100% потерь / —";
    ps.textContent="Среднее: Шлюз "+gwTxt+" · "+extLbl+" "+extTxt+" · "+fmtChartWindowMeta(pts,histStep);
  }
  const L=42,R=584,T=12,B=158,W=R-L,H=B-T;
  const all=(hiddenSeries.p.pgw?[]:gws).concat(hiddenSeries.p.pext?[]:exts);
  const rawMax=all.length?Math.max(...all):20;
  const yMax=Math.max(10,Math.ceil(rawMax/10)*10);
  const gCol=cssVar("--grid-line"),axCol=cssVar("--axis-txt");
  for(let i=0;i<=4;i++){
    const y=T+H*i/4;
    svg.appendChild(svgEl("line",{x1:L,y1:y,x2:R,y2:y,stroke:gCol,"stroke-width":1}));
    svg.appendChild(svgEl("text",{x:L-5,y:y+4,"text-anchor":"end",fill:axCol,"font-size":10},Math.round(yMax*(1-i/4))));
  }
  const n=pts.length;
  if(n<2){svg.appendChild(svgEl("text",{x:300,y:88,"text-anchor":"middle",fill:axCol,"font-size":13},"Собираем пинг..."));if(n===1)updatePingTip(0);return}
  const xs=pts.map((_,i)=>L+(W*i)/(n-1));
  const cGw=cssVar("--green-line"),cExt=cssVar("--purple");
  const sGw=buildSeries(pts,L,W,T,H,"pgw",0,yMax);
  const sExt=buildSeries(pts,L,W,T,H,"pext",0,yMax);
  const areaOp=Number(cssVar("--area-op"))||0.2;
  if(!hiddenSeries.p.pgw){
    drawAreaSegs(svg,sGw.segs,B,ensureGrad(svg,"pg-gw",cGw,areaOp*0.75));
    drawSegs(svg,sGw.segs,cGw,2);
  }
  if(!hiddenSeries.p.pext){
    drawAreaSegs(svg,sExt.segs,B,ensureGrad(svg,"pg-ext",cExt,areaOp));
    drawSegs(svg,sExt.segs,cExt,2.2);
  }
  addTimeLabels(svg,pts,xs);
  const g=svgEl("g",{id:"pcur",visibility:"hidden"});
  g.appendChild(svgEl("line",{x1:L,y1:T,x2:L,y2:B,stroke:cssVar("--crosshair"),"stroke-width":1}));
  const strokeDot=cssVar("--dot-ring");
  makeGlowDot(g,"pgdot",cGw,strokeDot,3.5);
  makeGlowDot(g,"pedot",cExt,strokeDot,3.6);
  g._xs=xs;g._gw=sGw.ys;g._ext=sExt.ys;
  svg.appendChild(g);
  updatePingTip(-1,false);
}

function renderAllCharts(){
  renderHistory();
  renderSpeedChart();
  renderPingChart();
}

function bindChart(id,chartKey,L,R,cb){
  const svg=document.getElementById(id);if(!svg)return;
  function pick(clientX){
    const pts=slicedPts(chartKey);
    if(pts.length<2)return;
    const rect=svg.getBoundingClientRect();if(!rect.width)return;
    const vx=((clientX-rect.left)/rect.width)*600;
    const frac=Math.min(1,Math.max(0,(vx-L)/(R-L)));
    cb(Math.round(frac*(pts.length-1)),true);
  }
  svg.addEventListener("mousemove",e=>pick(e.clientX));
  svg.addEventListener("click",e=>pick(e.clientX));
  svg.addEventListener("mouseleave",()=>{selIdx[chartKey]=-1;cb(-1,false)});
  svg.addEventListener("touchstart",e=>{if(e.touches&&e.touches[0])pick(e.touches[0].clientX)},{passive:true});
  svg.addEventListener("touchmove",e=>{if(e.touches&&e.touches[0])pick(e.touches[0].clientX)},{passive:true});
}

let lastApiData=null,offlineStreak=0,tm=null,htm=null,pollCtrl=null,pollGen=0;
let firstPollDone=false,histStarted=false,selfRestartUntilMs=0;
function setConnState(online,errDetail,opts){
  const cfg=opts||{};
  const dot=document.getElementById("conndot"),bar=document.getElementById("offlinebar"),txt=document.getElementById("offlinetxt"),rb=document.getElementById("reauthbtn");
  if(rb)rb.style.display="none";
  if(online){
    offlineStreak=0;
    if(dot)dot.className="dot on";
    if(bar){bar.classList.remove("show");bar.classList.remove("neutral");}
  }else if(cfg.restarting){
    if(dot)dot.className="dot warn";
    if(bar){bar.classList.add("show");bar.classList.add("neutral");}
    if(txt)txt.textContent="Веб-панель перезапускается, переподключение...";
  }else if(cfg.retrySec){
    offlineStreak++;
    if(dot)dot.className="dot warn";
    if(bar){bar.classList.add("show");bar.classList.remove("neutral");}
    if(txt)txt.textContent="Слишком много неверных попыток PIN — повтор через "+cfg.retrySec+" с.";
  }else{
    offlineStreak++;
    if(dot)dot.className="dot off";
    if(bar){bar.classList.add("show");bar.classList.remove("neutral");}
    if(txt)txt.textContent="Нет связи со шлюзом NetGate ("+(errDetail||"сетевая ошибка")+"). Повторная попытка...";
  }
}

function setReauthBar(show,cancelled){
  const bar=document.getElementById("offlinebar"),txt=document.getElementById("offlinetxt"),rb=document.getElementById("reauthbtn");
  if(show){
    if(bar){bar.classList.add("show");bar.classList.remove("neutral");}
    if(txt)txt.textContent=cancelled?"Ввод PIN отменён. PIN указан в /etc/default/pi-dash на шлюзе.":"Для загрузки данных нужен PIN.";
    if(rb)rb.style.display="";
  }else{
    if(rb)rb.style.display="none";
    if(bar&&offlineStreak===0){bar.classList.remove("show");bar.classList.remove("neutral");}
  }
}

async function promptGetAuth(hadPin){
  if(isHttpDemo())return;
  if(hadPin)clearStoredPin();
  if(tm){clearTimeout(tm);tm=null}
  if(htm){clearTimeout(htm);htm=null}
  if(authPromptActive)return;
  authPromptActive=true;
  try{
    const p=await openAuthModal();
    if(p){
      setReauthBar(false);
      u();
      if(histStarted)uh(true);
    }else{
      setReauthBar(true,true);
    }
  }finally{
    authPromptActive=false;
  }
}

function parseRetryAfterSec(resp,fallback){
  const raw=resp&&resp.headers?resp.headers.get("Retry-After"):"";
  const n=Number.parseInt(String(raw||"").trim(),10);
  if(Number.isFinite(n)&&n>0)return Math.min(300,Math.max(1,n));
  return fallback;
}
function applyApiSnapshot(d){
  lastApiData=d;
  applyHttpDemoUi(d.http_demo===true);
  setConnState(true);
  for(const k of ["cpu","mu","mt","ag","pw","cn","ru","up","vrx","vtx","rx","tx"]){
    const el=document.getElementById(k);if(el)el.textContent=d[k];
  }
  const tEl=document.getElementById("t");
  if(tEl){
    if(isNumVal(d.t)){
      const tv=Number(d.t);
      tEl.textContent=tv.toFixed(1)+" °C";
      tEl.style.color=tv<60?"var(--ok)":(tv<=70?"var(--warn)":"var(--err)");
    }else{
      tEl.textContent="н/д";
      tEl.style.color="var(--text-muted)";
    }
  }
  const mpEl=document.getElementById("mp");
  if(mpEl)mpEl.textContent=Number(d.mp||0).toFixed(1)+"%";
  const upHdr=document.getElementById("uphdr");if(upHdr)upHdr.textContent=d.up||"--";
  const syspw=document.getElementById("syspw");if(syspw)syspw.textContent=d.pw||"--";
  const sysru=document.getElementById("sysru");
  if(sysru){
    const rh=d.ru_health;
    if(rh&&typeof rh==="object"){
      sysru.textContent=(d.ru||"0")+(rh.age_txt?" · "+rh.age_txt:"");
      sysru.style.color=rh.ok?"":"var(--warn)";
      sysru.title="Статус ru.zone: "+(rh.status||"—");
    }else{
      sysru.textContent=d.ru||"0";
      sysru.style.color="";
      sysru.title="";
    }
  }
  const diskv=document.getElementById("diskv"),diskb=document.getElementById("diskb"),disks=document.getElementById("disks");
  const dk=d.disk;
  if(dk&&typeof dk==="object"&&isNumVal(dk.total_gb)&&isNumVal(dk.used_gb)){
    const fp=isNumVal(dk.free_pct)?Number(dk.free_pct):0;
    const up=isNumVal(dk.used_pct)?Number(dk.used_pct):Math.max(0,100-fp);
    if(diskv)diskv.textContent=Number(dk.used_gb).toFixed(1)+" / "+Number(dk.total_gb).toFixed(1)+" ГБ";
    if(diskb){
      diskb.style.width=Math.min(100,Math.max(0,up))+"%";
      diskb.className="fill"+(fp<15?" err":(fp<25?" warn":""));
    }
    if(disks){
      disks.textContent="Свободно: "+Number(dk.free_gb).toFixed(1)+" ГБ ("+fp.toFixed(1)+"%)";
      disks.style.color=fp<15?"var(--err)":(fp<25?"var(--warn)":"");
    }
  }else{
    if(diskv)diskv.textContent="-- / -- ГБ";
    if(diskb){diskb.style.width="0%";diskb.className="fill"}
    if(disks){disks.textContent="Свободно: -- ГБ (--%)";disks.style.color=""}
  }
  const syscn=document.getElementById("syscn");if(syscn)syscn.textContent=d.cn||"0";
  const ls=document.getElementById("lastsync");if(ls)ls.textContent=fmtTimeSec(new Date());

  const cb=document.getElementById("cb");
  if(cb){
    const cv=Math.min(100,Math.max(0,Number(d.cpu)||0));
    cb.style.width=cv+"%";
    cb.className="fill"+(cv>85?" err":(cv>65?" warn":""));
  }
  const mv=Math.min(100,Math.max(0,Number(d.mp)||0));
  const memCls="fill"+(mv>85?" err":(mv>70?" warn":""));
  const mb=document.getElementById("mb");
  if(mb){
    mb.style.width=mv+"%";
    mb.className=memCls;
  }
  const hasSwapNum=isNumVal(d.st);
  const hasSwap=hasSwapNum&&Number(d.st)>0;
  const ramlbl=document.getElementById("ramlbl");
  if(ramlbl)ramlbl.textContent=(hasSwapNum&&!hasSwap)?"RAM":"RAM / ZRAM";
  const mr=document.getElementById("memr"),mrb=document.getElementById("memrb"),mrs=document.getElementById("memrs");
  if(mr)mr.textContent=d.mu+" / "+d.mt+" МБ ("+Number(d.mp||0).toFixed(1)+"%)";
  if(mrb){mrb.style.width=mv+"%";mrb.className=memCls;}
  if(mrs)mrs.textContent="Доступно: "+(isNumVal(d.ma)?d.ma:"--")+" МБ";
  const swaplbl=document.getElementById("swaplbl"),swapbar=document.getElementById("swapbar");
  const ms=document.getElementById("mems"),msb=document.getElementById("memsb"),mss=document.getElementById("memss");
  if(hasSwapNum&&!hasSwap){
    if(swaplbl)swaplbl.textContent="Swap";
    if(ms)ms.textContent="отключён";
    if(swapbar)swapbar.style.display="none";
    if(msb)msb.style.width="0%";
    if(mss)mss.textContent="Файл подкачки / ZRAM не используется";
  }else{
    if(swaplbl)swaplbl.textContent="ZRAM / Swap";
    if(ms)ms.textContent=(isNumVal(d.su)?d.su:"--")+" / "+(hasSwapNum?d.st:"--")+" МБ";
    if(swapbar)swapbar.style.display="";
    if(msb)msb.style.width=Math.min(100,Math.max(0,Number(d.sp)||0))+"%";
    if(mss)mss.textContent="Использовано: "+(isNumVal(d.sp)?Number(d.sp).toFixed(1):"--")+"%";
  }

  const pg=document.getElementById("pgwl"),pe=document.getElementById("pextl");
  if(pg)pg.textContent=isNumVal(d.pgw)?Number(d.pgw).toFixed(0):"--";
  if(pe)pe.textContent=isNumVal(d.pext)?Number(d.pext).toFixed(0):"--";

  const nextPause=Number(d.ag_pause_until)||0;
  agPauseUntil=(nextPause>Date.now()/1000)?nextPause:0;
  ensureAgTimerLoop();

  const agEl=document.getElementById("ag");
  if(agEl){
    if(agPauseUntil>Date.now()/1000&&d.ag!=="Остановлен")agEl.textContent="Пауза";
    agEl.style.color=(agEl.textContent==="Активен")?"var(--ok)":((agEl.textContent==="Пауза"||agEl.textContent==="Неизвестно")?"var(--warn)":"var(--err)");
  }

  renderGateway(d);
  renderDevices(d.devices||[]);
}
async function u(){
  if(tm){clearTimeout(tm);tm=null}
  if(document.hidden===true)return;
  if(pollCtrl){try{pollCtrl.abort()}catch(_){}pollCtrl=null}
  const gen=++pollGen;
  const ctrl=new AbortController();
  pollCtrl=ctrl;
  const tOut=setTimeout(()=>ctrl.abort(),8000);
  let nextDelayMs=4000;
  try{
    const curPin=shouldSendPinHeader()?readStoredPin():"";
    const hdrs=curPin?{"X-Auth-Token":curPin}:{};
    const resp=await fetch("/api",{headers:hdrs,signal:ctrl.signal});
    if(gen!==pollGen)return;
    if(resp.status===401){
      if(isHttpDemo())return;
      let d401=null;try{d401=await resp.json()}catch(_){}
      if(gen!==pollGen)return;
      if(d401&&d401.auth_required){
        httpDemoMode=false;
        serverDemoChecked=true;
        if(!curPin&&readStoredPin()){u();return;}
        promptGetAuth(!!curPin);
        return;
      }
      throw new Error("HTTP 401");
    }
    if(resp.status===429){
      const waitSec=parseRetryAfterSec(resp,15);
      nextDelayMs=waitSec*1000;
      setConnState(false,"429",{retrySec:waitSec});
      return;
    }
    if(!resp.ok)throw new Error("HTTP "+resp.status);
    const d=await resp.json();
    if(gen!==pollGen)return;
    selfRestartUntilMs=0;
    serverDemoChecked=true;
    firstPollDone=true;
    applyApiSnapshot(d);
    if(!histStarted){
      histStarted=true;
      uh(false);
    }
    if(activeTab==="system"&&!isHttpDemo()){
      if(readStoredPin()&&sysLogState==="nopin"&&!sysLogCtrl)loadSystemLogs(false,false);
      if(!updatesLoadedAt&&!updatesCtrl)loadUpdates(false);
    }
  }catch(e){
    if(gen!==pollGen)return;
    if(selfRestartUntilMs>Date.now()){
      nextDelayMs=1500;
      setConnState(false,"restarting",{restarting:true});
    }else{
      selfRestartUntilMs=0;
      const msg=(e&&e.name==="AbortError")?"таймаут":(e&&e.message?e.message:"сбой сети");
      setConnState(false,msg);
    }
  }finally{
    clearTimeout(tOut);
    if(pollCtrl===ctrl)pollCtrl=null;
  }
  if(gen===pollGen&&document.hidden!==true){
    if(tm){clearTimeout(tm);tm=null}
    tm=setTimeout(u,nextDelayMs);
  }
}

async function uh(force){
  if(htm){clearTimeout(htm);htm=null}
  if(document.hidden===true)return;
  if(histCtrl){try{histCtrl.abort()}catch(_){}histCtrl=null}
  const reqRng=curRange;
  const ctrl=new AbortController();
  histCtrl=ctrl;
  const tOut=setTimeout(()=>ctrl.abort(),10000);
  let nextHistMs=30000;
  try{
    const curPin=shouldSendPinHeader()?readStoredPin():"";
    const hdrs=curPin?{"X-Auth-Token":curPin}:{};
    const resp=await fetch("/api/history?range="+encodeURIComponent(reqRng),{headers:hdrs,signal:ctrl.signal});
    if(resp.status===401){
      if(isHttpDemo())return;
      if(histCtrl!==ctrl)return;
      let d401=null;try{d401=await resp.json()}catch(_){}
      if(histCtrl!==ctrl)return;
      if(d401&&d401.auth_required){
        httpDemoMode=false;
        serverDemoChecked=true;
        if(!curPin&&readStoredPin()){uh(true);return;}
        promptGetAuth(!!curPin);
        return;
      }
      throw new Error("HTTP 401");
    }
    if(resp.status===429){
      if(histCtrl!==ctrl)return;
      const waitSec=parseRetryAfterSec(resp,15);
      nextHistMs=waitSec*1000;
      setConnState(false,"429",{retrySec:waitSec});
      return;
    }
    if(!resp.ok)throw new Error("HTTP "+resp.status);
    const r=await resp.json();
    if(histCtrl!==ctrl||reqRng!==curRange)return;
    if(Array.isArray(r.points)){
      histStep=Number(r.step_sec||r.step)||30;
      histPts=r.points;
      renderAllCharts();
    }
  }catch(e){
    if(e&&e.name==="AbortError"&&histCtrl!==ctrl)return;
    const msg=(e&&e.name==="AbortError")?"таймаут":(e&&e.message?e.message:"сбой сети");
    if(force)toast("История ("+(RANGE_LBL[reqRng]||reqRng)+"): "+msg,"err");
  }finally{
    clearTimeout(tOut);
    if(histCtrl===ctrl)histCtrl=null;
  }
  if(document.hidden!==true)htm=setTimeout(uh,nextHistMs);
}

function exportSnapshot(){
  const snap={
    exported_at:new Date().toISOString(),
    api:lastApiData||null,
    history:{step:histStep,points:histPts},
    probe:lastProbe||null,
    system_log:sysLogEntries.slice()
  };
  try{
    const blob=new Blob([JSON.stringify(snap,null,2)],{type:"application/json;charset=utf-8"});
    const url=URL.createObjectURL(blob);
    const a=document.createElement("a");
    a.href=url;
    a.download="netgate-snapshot-"+Math.floor(Date.now()/1000)+".json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(()=>URL.revokeObjectURL(url),1000);
    toast("Снимок JSON скачан","ok");
  }catch(_){
    toast("Не удалось экспортировать JSON","err");
  }
}

/* Command Palette */
const CMD_ITEMS=[
  {id:"t-ov",label:"Перейти: Обзор",grp:"Раздел",run:()=>setTab("overview")},
  {id:"t-tl",label:"Перейти: Телеметрия",grp:"Раздел",run:()=>setTab("telemetry")},
  {id:"t-dv",label:"Перейти: Устройства",grp:"Раздел",run:()=>setTab("devices")},
  {id:"t-sy",label:"Перейти: Система",grp:"Раздел",run:()=>setTab("system")},
  {id:"theme",label:"Переключить тему (тёмная / светлая)",grp:"Вид",run:toggleTheme},
  {id:"r-15m",label:"Диапазон графиков: 15м",grp:"Графики",run:()=>setRange("15m")},
  {id:"r-1h",label:"Диапазон графиков: 1ч",grp:"Графики",run:()=>setRange("1h")},
  {id:"r-6h",label:"Диапазон графиков: 6ч",grp:"Графики",run:()=>setRange("6h")},
  {id:"r-24h",label:"Диапазон графиков: 24ч",grp:"Графики",run:()=>setRange("24h")},
  {id:"probe",label:"Проверка связи",grp:"Диагностика",run:()=>runProbe(document.getElementById("prbbtn2"))},
  {id:"xall",label:"Переключить «Всё через Xray»",grp:"Управление",run:()=>confirmToggleXrayAll(document.getElementById("xallbtn"))},
  {id:"p2p",label:"Блокировка торрентов на wg0",grp:"Управление",run:()=>toggleP2pBlock(document.getElementById("p2pbtn"))},
  {id:"nettop",label:"Показать кто шумит в сети",grp:"Устройства",run:()=>{setTab("devices");loadNetTop(document.getElementById("nettopbtn"))}},
  {id:"rst",label:"Перезапустить WireGuard (wg0)",grp:"Управление",run:()=>restartServiceConfirm("wg-quick@wg0",document.querySelector('.svc-rst-btn[data-svc="wg-quick@wg0"]'))},
  {id:"dns",label:"Сброс DNS (AdGuard)",grp:"Управление",run:()=>act("/dns",document.getElementById("dnsbtn"),{label:"Сброс DNS",okText:"AdGuard перезапускается..."})},
  {id:"rt",label:"Обновить маршруты",grp:"Управление",run:()=>act("/routes",document.getElementById("rtbtn"),{label:"Маршруты",okText:"Маршруты обновляются..."})},
  {id:"upd",label:"Проверить обновления компонентов",grp:"Управление",run:()=>{setTab("system");loadUpdates(true,document.getElementById("updcheckbtn"))}},
  {id:"ag15",label:"Пауза AdGuard на 15 мин",grp:"AdGuard",run:()=>pauseAg(15)},
  {id:"ag30",label:"Пауза AdGuard на 30 мин",grp:"AdGuard",run:()=>pauseAg(30)},
  {id:"ag60",label:"Пауза AdGuard на 1 час",grp:"AdGuard",run:()=>pauseAg(60)},
  {id:"ag0",label:"Возобновить защиту AdGuard",grp:"AdGuard",run:()=>pauseAg(0)},
  {id:"exp",label:"Снимок отладки (JSON)",grp:"Система",run:exportSnapshot},
  {id:"pin",label:"Сменить PIN",grp:"Доступ",run:openPinModal},
  {id:"out",label:"Выйти (удалить PIN из браузера)",grp:"Доступ",run:confirmLogoutPin},
  {id:"reboot",label:"Перезагрузить шлюз",grp:"Опасные действия",danger:true,run:()=>rebootSystemConfirm(document.getElementById("rebootbtn"))}
];
let cmdOpen=false,cmdFiltered=[],cmdSel=0,cmdFocusTimer=null;
function openCmd(){
  closeLogUnitMenu(false);
  const m=document.getElementById("cmdmodal"),inp=document.getElementById("cmdinp");
  if(!m||!inp)return;
  if(cmdFocusTimer){clearTimeout(cmdFocusTimer);cmdFocusTimer=null;}
  if(!m.classList.contains("open"))saveModalTrigger("cmdmodal");
  cmdOpen=true;
  inp.value="";
  m.classList.add("open");
  renderCmd("");
  cmdFocusTimer=setTimeout(()=>{cmdFocusTimer=null;if(cmdOpen)inp.focus()},20);
}
function closeCmd(restoreFocus){
  if(cmdFocusTimer){clearTimeout(cmdFocusTimer);cmdFocusTimer=null;}
  const m=document.getElementById("cmdmodal");
  const wasOpen=!!(m&&m.classList.contains("open"));
  if(m)m.classList.remove("open");
  cmdOpen=false;
  if(wasOpen&&restoreFocus!==false)restoreModalTrigger("cmdmodal");
}
function runFromCmd(fn){
  const trig=modalTriggers["cmdmodal"];
  closeCmd(false);
  modalTriggers["cmdmodal"]=null;
  if(trig&&trig.isConnected&&!trig.disabled&&typeof trig.focus==="function"){
    try{trig.focus()}catch(_){}
  }else if(document.activeElement&&document.activeElement.id==="cmdinp"){
    try{document.activeElement.blur()}catch(_){}
  }
  fn();
}
function renderCmd(q){
  const box=document.getElementById("cmdlist");if(!box)return;
  const s=(q||"").trim().toLowerCase();
  const demo=isHttpDemo();
  const allowedGrps=new Set(["Раздел","Вид","Графики","Диагностика"]);
  cmdFiltered=CMD_ITEMS.filter(it=>(!demo||allowedGrps.has(it.grp))&&(!s||it.label.toLowerCase().includes(s)||it.grp.toLowerCase().includes(s)));
  if(cmdSel>=cmdFiltered.length)cmdSel=0;
  box.textContent="";
  if(!cmdFiltered.length){
    box.appendChild(mkEl("div","sub","Команды не найдены"));
    return;
  }
  cmdFiltered.forEach((it,idx)=>{
    if(it.danger&&idx>0&&!cmdFiltered[idx-1].danger){
      box.appendChild(mkEl("div","cmd-sep"));
    }
    const b=mkEl("button","cmd-item"+(it.danger?" danger-item":"")+(idx===cmdSel?" sel":""));
    b.type="button";
    b.appendChild(mkEl("span","cmd-item-l",it.label));
    b.appendChild(mkEl("span","cmd-grp",it.grp));
    b.onclick=()=>{runFromCmd(it.run)};
    box.appendChild(b);
  });
  const selEl=box.querySelector(".cmd-item.sel");
  if(selEl&&typeof selEl.scrollIntoView==="function")selEl.scrollIntoView({block:"nearest"});
}

async function pauseAg(minutes,btn){
  const d=await act("/ag_pause",btn,{
    label:"Пауза AdGuard",
    body:{minutes:minutes},
    timeout:45000,
    onOk:res=>{
      const u_ts=Number(res&&res.ag_pause_until)||0;
      agPauseUntil=(u_ts>Date.now()/1000)?u_ts:0;
      ensureAgTimerLoop();
    }
  });
  return d;
}

/* Wire events */
document.querySelectorAll(".tab").forEach(b=>b.addEventListener("click",()=>setTab(b.dataset.tab)));
document.querySelectorAll("[data-win] button").forEach(b=>{
  b.addEventListener("click",()=>setRange(b.dataset.r));
});
document.querySelectorAll(".leg-btn[data-chart]").forEach(b=>{
  b.addEventListener("click",()=>{
    const ck=b.dataset.chart,sk=b.dataset.key;
    hiddenSeries[ck][sk]=!hiddenSeries[ck][sk];
    b.classList.toggle("off",!!hiddenSeries[ck][sk]);
    if(ck==="h")renderHistory();
    else if(ck==="s")renderSpeedChart();
    else if(ck==="p")renderPingChart();
  });
});
document.querySelectorAll("[data-agp]").forEach(b=>{
  b.addEventListener("click",()=>pauseAg(Number(b.dataset.agp),b));
});
document.getElementById("modepill").addEventListener("click",()=>{
  confirmToggleXrayAll(document.getElementById("xallbtn"));
});
document.getElementById("xallbtn").addEventListener("click",function(){confirmToggleXrayAll(this)});
document.getElementById("confirm-ok").addEventListener("click",()=>closeConfirmModal(true));
document.getElementById("confirm-cancel").addEventListener("click",()=>closeConfirmModal(false));
document.getElementById("confirm-modal").addEventListener("click",e=>{if(e.target===e.currentTarget)closeConfirmModal(false)});
document.querySelectorAll(".svc-rst-btn").forEach(b=>{
  b.addEventListener("click",()=>restartServiceConfirm(b.dataset.svc||"",b));
});
document.getElementById("rebootbtn").addEventListener("click",function(){rebootSystemConfirm(this)});
document.getElementById("updcheckbtn").addEventListener("click",function(){loadUpdates(true,this)});
document.getElementById("p2pbtn").addEventListener("click",function(){toggleP2pBlock(this)});
document.getElementById("nettopbtn").addEventListener("click",function(){loadNetTop(this)});
document.getElementById("dnsbtn").addEventListener("click",function(){act("/dns",this,{label:"Сброс DNS",okText:"AdGuard перезапускается..."})});
document.getElementById("rtbtn").addEventListener("click",function(){act("/routes",this,{label:"Маршруты",okText:"Маршруты обновляются..."})});
document.getElementById("prbbtn").addEventListener("click",function(){runProbe(this)});
document.getElementById("prbbtn2").addEventListener("click",function(){runProbe(this)});
document.getElementById("themebtn").addEventListener("click",toggleTheme);
document.getElementById("cmdbtn").addEventListener("click",openCmd);
document.getElementById("reauthbtn").addEventListener("click",()=>{setReauthBar(false);promptGetAuth(false)});
document.getElementById("authbtn").addEventListener("click",()=>{
  if(readStoredPin()){
    confirmLogoutPin();
  }else{
    openAuthModal().then(p=>{if(p){setReauthBar(false);if(activeTab==="system"){loadSystemLogs(false);loadUpdates(false)}u();uh(true)}});
  }
});
document.getElementById("openpinbtn").addEventListener("click",openPinModal);
document.getElementById("logoutbtn").addEventListener("click",confirmLogoutPin);
document.getElementById("expbtn").addEventListener("click",exportSnapshot);
document.getElementById("logrefbtn").addEventListener("click",()=>{loadSystemLogs(true,false)});
function getLogUnitOpts(){
  return Array.from(document.querySelectorAll("#logunitmenu .log-dd-opt"));
}
function closeLogUnitMenu(restoreFocus){
  const dd=document.getElementById("logunit");
  const btn=document.getElementById("logunitbtn");
  const menu=document.getElementById("logunitmenu");
  if(!dd||!btn||!menu)return;
  if(menu.hidden)return;
  menu.hidden=true;
  menu.classList.remove("align-right");
  dd.classList.remove("open");
  const lc=dd.closest(".card");
  if(lc)lc.classList.remove("dd-open");
  const sb=dd.closest(".sys-bottom");
  if(sb)sb.classList.remove("dd-open");
  btn.setAttribute("aria-expanded","false");
  if(restoreFocus)btn.focus();
}
function openLogUnitMenu(focusLast){
  const dd=document.getElementById("logunit");
  const btn=document.getElementById("logunitbtn");
  const menu=document.getElementById("logunitmenu");
  if(!dd||!btn||!menu||btn.disabled)return;
  menu.classList.remove("align-right");
  menu.hidden=false;
  dd.classList.add("open");
  const lc=dd.closest(".card");
  if(lc)lc.classList.add("dd-open");
  const sb=dd.closest(".sys-bottom");
  if(sb)sb.classList.add("dd-open");
  if(typeof menu.getBoundingClientRect==="function"&&menu.getBoundingClientRect().right>(window.innerWidth||360)-12){
    menu.classList.add("align-right");
  }
  btn.setAttribute("aria-expanded","true");
  const opts=getLogUnitOpts();
  const target=focusLast?opts[opts.length-1]:(opts.find(o=>o.dataset.val===logUnit)||opts[0]);
  if(target)target.focus();
}
function setLogUnit(unit,doLoad){
  const opts=getLogUnitOpts();
  const next=opts.some(o=>o.dataset.val===unit)?unit:"all";
  logUnit=next;
  const lbl=document.getElementById("logunitlbl");
  opts.forEach(o=>{
    const sel=(o.dataset.val===next);
    o.classList.toggle("active",sel);
    o.setAttribute("aria-selected",sel?"true":"false");
    if(sel&&lbl)lbl.textContent=o.textContent;
  });
  if(doLoad)loadSystemLogs(false,true);
}
const logUnitBtn=document.getElementById("logunitbtn");
const logUnitMenu=document.getElementById("logunitmenu");
if(logUnitBtn&&logUnitMenu){
  logUnitBtn.addEventListener("click",()=>{
    if(logUnitMenu.hidden)openLogUnitMenu(false);
    else closeLogUnitMenu(false);
  });
  logUnitBtn.addEventListener("keydown",e=>{
    if(e.key==="ArrowDown"||e.key==="Enter"||e.key===" "){e.preventDefault();openLogUnitMenu(false)}
    else if(e.key==="ArrowUp"){e.preventDefault();openLogUnitMenu(true)}
  });
  logUnitMenu.addEventListener("keydown",e=>{
    const opts=getLogUnitOpts();
    const idx=opts.indexOf(document.activeElement);
    if(e.key==="ArrowDown"){e.preventDefault();opts[(idx+1+opts.length)%opts.length].focus()}
    else if(e.key==="ArrowUp"){e.preventDefault();opts[(idx-1+opts.length)%opts.length].focus()}
    else if(e.key==="Home"){e.preventDefault();if(opts[0])opts[0].focus()}
    else if(e.key==="End"){e.preventDefault();if(opts.length)opts[opts.length-1].focus()}
    else if(e.key==="Enter"||e.key===" "){
      e.preventDefault();
      if(idx>=0){setLogUnit(opts[idx].dataset.val||"all",true);closeLogUnitMenu(true)}
    }else if(e.key==="Tab"){closeLogUnitMenu(false)}
  });
  getLogUnitOpts().forEach(o=>{
    o.addEventListener("click",()=>{
      setLogUnit(o.dataset.val||"all",true);
      closeLogUnitMenu(true);
    });
  });
  document.addEventListener("click",e=>{
    const dd=document.getElementById("logunit");
    if(dd&&!dd.contains(e.target))closeLogUnitMenu(false);
  });
}
document.querySelectorAll("#loglvl button").forEach(b=>{
  b.addEventListener("click",()=>{
    document.querySelectorAll("#loglvl button").forEach(x=>x.classList.toggle("active",x===b));
    logLevel=b.dataset.lv==="info"?"info":"warn";
    if(!logSinceManual){
      logSince=logLevel==="warn"?"24h":"all";
      syncLogSinceButtons();
    }
    loadSystemLogs(false,true);
  });
});
document.querySelectorAll("#logsince button").forEach(b=>{
  b.addEventListener("click",()=>{
    const raw=b.dataset.since;
    logSince=(raw==="24h"||raw==="boot"||raw==="all")?raw:"24h";
    logSinceManual=true;
    syncLogSinceButtons();
    loadSystemLogs(false,true);
  });
});
document.getElementById("pinform").addEventListener("submit",submitPin);
document.getElementById("pincancel").addEventListener("click",closePinModal);
document.getElementById("pinmodal").addEventListener("click",e=>{if(e.target===e.currentTarget)closePinModal()});
document.getElementById("authform").addEventListener("submit",async e=>{
  e.preventDefault();
  if(isHttpDemo()){closeAuthModal(null);return}
  const inp=document.getElementById("authinp"),err=document.getElementById("autherr");
  const subBtn=e.currentTarget.querySelector('button[type="submit"]');
  const val=inp.value;
  if(!isAsciiPin(val)){err.textContent="PIN должен содержать только латинские буквы, цифры и допустимые символы.";return}
  err.textContent="";
  if(subBtn){subBtn.disabled=true;subBtn.textContent="Проверка...";}
  try{
    const r=await fetchWithTimeout("/api",{headers:{"X-Auth-Token":val}},8000);
    if(r.status===401){
      err.textContent="Неверный PIN.";
      return;
    }
    if(r.status===429){
      const waitSec=parseRetryAfterSec(r,60);
      err.textContent="Слишком много попыток. Повторите через "+waitSec+" с.";
      return;
    }
    if(!r.ok){
      err.textContent="Ошибка проверки PIN (HTTP "+r.status+").";
      return;
    }
    let d=null;try{d=await r.json()}catch(_){}
    serverDemoChecked=true;
    firstPollDone=true;
    saveStoredPin(val);
    if(d&&typeof d==="object")applyApiSnapshot(d);
    if(!histStarted){histStarted=true;uh(true);}
    closeAuthModal(val);
  }catch(_){
    err.textContent="Сбой сети при проверке PIN.";
  }finally{
    if(subBtn){subBtn.disabled=false;subBtn.textContent="Продолжить";}
  }
});
document.getElementById("authcancel").addEventListener("click",()=>closeAuthModal(null));
document.getElementById("authmodal").addEventListener("click",e=>{if(e.target===e.currentTarget)closeAuthModal(null)});
document.getElementById("cmdmodal").addEventListener("click",e=>{if(e.target===e.currentTarget)closeCmd()});
document.getElementById("cmdinp").addEventListener("input",e=>{cmdSel=0;renderCmd(e.target.value)});
document.getElementById("cmdinp").addEventListener("keydown",e=>{
  if(e.key==="ArrowDown"){e.preventDefault();cmdSel=(cmdSel+1)%Math.max(1,cmdFiltered.length);renderCmd(e.target.value)}
  else if(e.key==="ArrowUp"){e.preventDefault();cmdSel=(cmdSel-1+Math.max(1,cmdFiltered.length))%Math.max(1,cmdFiltered.length);renderCmd(e.target.value)}
  else if(e.key==="Enter"){e.preventDefault();if(cmdFiltered[cmdSel]){const fn=cmdFiltered[cmdSel].run;runFromCmd(fn)}}
});
document.getElementById("devsearch").addEventListener("input",e=>{devQuery=e.target.value;renderDevices()});
document.querySelectorAll("#devflt button").forEach(b=>{
  b.addEventListener("click",()=>{
    document.querySelectorAll("#devflt button").forEach(x=>x.classList.toggle("active",x===b));
    devFilter=b.dataset.flt||"all";
    renderDevices();
  });
});

document.addEventListener("keydown",e=>{
  const tag=(e.target&&e.target.tagName)||"";
  const typing=(tag==="INPUT"||tag==="TEXTAREA"||tag==="SELECT");
  if(e.key==="Tab"){
    trapModalFocus(e);
    return;
  }
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){
    e.preventDefault();
    if(
      document.getElementById("confirm-modal").classList.contains("open")||
      document.getElementById("authmodal").classList.contains("open")||
      document.getElementById("pinmodal").classList.contains("open")
    )return;
    if(cmdOpen)closeCmd();else openCmd();
    return;
  }
  if(e.key==="Escape"){
    if(document.getElementById("confirm-modal").classList.contains("open")){closeConfirmModal(false);return;}
    if(cmdOpen){closeCmd();return;}
    if(document.getElementById("authmodal").classList.contains("open")){closeAuthModal(null);return;}
    if(document.getElementById("pinmodal").classList.contains("open")){closePinModal();return;}
    const lum=document.getElementById("logunitmenu");
    if(lum&&!lum.hidden){closeLogUnitMenu(true);return;}
    return;
  }
  if(!typing&&e.shiftKey&&e.key.toLowerCase()==="t"){
    e.preventDefault();
    toggleTheme();
  }
});

bindChart("hchart","h",36,564,updateChartTip);
bindChart("schart","s",42,584,updateSpeedTip);
bindChart("pchart","p",42,584,updatePingTip);

sanitizeStoredPin();
applyHttpDemoUi(httpDemoMode);
updateAuthUi();
lastProbe=loadLastProbe();
renderProbeMap();
renderSystemLogs();
applyTheme(document.documentElement.getAttribute("data-theme")||"dark");

document.addEventListener("visibilitychange",()=>{
  if(document.hidden===true){
    if(tm){clearTimeout(tm);tm=null}
    if(htm){clearTimeout(htm);htm=null}
  }else{
    u();
    if(histStarted)uh();
  }
});
u();
if("serviceWorker"in navigator&&window.isSecureContext){navigator.serviceWorker.register("/sw.js").catch(()=>{})}
