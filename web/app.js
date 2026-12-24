"use strict";

const $ = id => document.getElementById(id);
const icons = {
  book: "M12 6c-3-2-6-2-10-1v14c4-1 7-1 10 1 3-2 6-2 10-1V5c-4-1-7-1-10 1v14",
  upload: "M12 16V3m-5 5 5-5 5 5M4 15v4q0 2 2 2h12q2 0 2-2v-4",
  download: "M12 3v13m-5-5 5 5 5-5M4 16v3q0 2 2 2h12q2 0 2-2v-3",
  pen: "m14 5 5 5M3 21l5-1L21 7q1-1 0-2l-2-2q-1-1-2 0L4 16zM13 21h8",
  keyboard: "M4 5h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V7q0-2 2-2ZM6 9h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M6 12h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M8 15h8",
  paste: "M9 4H6q-2 0-2 2v13q0 2 2 2h12q2 0 2-2V6q0-2-2-2h-3M9 3h6v4H9zM8 12h8m-8 4h6",
  tamper: "M14 2H5v20h14V7zM14 2v5h5M9 11l6 6m0-6-6 6",
  bot: "M12 7V3h-2M6 7h12q2 0 2 2v9q0 2-2 2H6q-2 0-2-2V9q0-2 2-2ZM1.5 12v3m21-3v3M9 12v2m6-2v2m-5 3h4",
  file: "M14 2H5v20h14V7zM14 2v5h5M9 12h6m-6 4h6",
  plus: "M5 12h14M12 5v14",
  link: "M10 13.5a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-2 2M14 10.5a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l2-2",
  shield: "M12 2 3.5 5.5V11q0 7 8.5 11 8.5-4 8.5-11V5.5zM8.5 12l2.4 2.4 4.8-5",
  rejected: "M12 2 3.5 5.5V11q0 7 8.5 11 8.5-4 8.5-11V5.5zM9 9l6 6m0-6-6 6",
  code: "m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  hash: "M10 3 6 21M18 3l-4 18M4 9h17M3 15h17",
  key: "M14 14a6 6 0 1 0-4-4l-8 8v4h4v-3h3v-2h2zM16 8h.1",
  radio: "M14 12a2 2 0 1 1-4 0 2 2 0 0 1 4 0M7.8 7.8a6 6 0 0 0 0 8.4m8.4 0a6 6 0 0 0 0-8.4M5 5a10 10 0 0 0 0 14m14 0a10 10 0 0 0 0-14",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2",
  x: "M6 6l12 12M6 18 18 6",
  ok: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M7.5 12l3 3 6-6",
  no: "M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M9 9l6 6m0-6-6 6",
};
function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns,"svg");
  for (const [key, value] of Object.entries({viewBox:"0 0 24 24", class:"icon", fill:"none",
    stroke:"currentColor","stroke-width":1.8,"stroke-linejoin":"round","stroke-linecap":"round","aria-hidden":true}))
    svg.setAttribute(key,value);
  const path = document.createElementNS(ns,"path");
  path.setAttribute("d", icons[name]);
  svg.append(path);
  return svg;
}
document.querySelectorAll("[data-icon]").forEach(el => el.prepend(icon(el.dataset.icon)));
document.querySelectorAll("[data-open]").forEach(el => el.onclick = () => $(el.dataset.open).showModal());

const editor = $("editor");
let generation = 0, mode = "", live = null, current = null, shown = [], body = "", notice;
const lengthOf = str => Array.from(str).length;
function toast(message) {
  $("toast").textContent = message;
  $("toast").hidden = false;
  clearTimeout(notice);
  notice = setTimeout(() => $("toast").hidden=true, 3700);
}
async function api(name, data, keepalive=false) {
  const response = await fetch("/api/"+name, {method:"POST", keepalive,
    headers:{"Content-Type":"application/json","X-Witness":"1"},body:JSON.stringify(data)});
  const json = await response.json();
  if (!response.ok) throw Error(json.error || "本地服务未响应");
  return json;
}
function download(text, suffix) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type:suffix.endsWith("json")?"application/json":"text/plain;charset=utf-8"}));
  link.download = "edel-03"+suffix;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),15000);
}
$("save").onclick = () => {
  download(mode === "live" ? editor.value : body,".txt");
  if (mode==="live") live.savedVersion=live.version;
};

function plot() {
  const canvas = $("plot"), ctx = canvas.getContext("2d");
  const w = canvas.clientWidth, h = canvas.clientHeight, dpr = window.devicePixelRatio || 1;
  const end = shown.at(-1)?.at_ms || 0, span = Math.max(end,1000);
  canvas.width = w*dpr;
  canvas.height = h*dpr;
  ctx.scale(dpr,dpr);
  ctx.strokeStyle = "#263141";
  ctx.setLineDash([3,4]);
  ctx.beginPath();
  for (let i=0;i<=4;i++) {
    const x = Math.round((w-1)*i/4)+.5, y = Math.round((h-1)*i/4)+.5;
    ctx.moveTo(x,0);ctx.lineTo(x,h);ctx.moveTo(0,y);ctx.lineTo(w,y);
  }
  ctx.stroke();
  const baseline = Math.round(h*.75);
  ctx.fillStyle = "#344355";
  ctx.fillRect(0,baseline,w,1);
  let last = -(shown[1]?.at_ms || 300);
  for (const point of shown) {
    const x = Math.round(4+(w-8)*(point.at_ms/span));
    const gap = point.at_ms-last;
    last = point.at_ms;
    if (point.jump) {
      ctx.fillStyle="#8692a0";ctx.fillRect(x-1,baseline-5,2,10);
      continue;
    }
    if (point.deleted) {
      ctx.fillStyle="#f1f6fc";ctx.fillRect(x-1,baseline+2,3,Math.min(.2*h,10+3*point.deleted));
    }
    if (!point.typed && !point.pasted) continue;
    const amp = point.pasted ? .7 : Math.max(.085,Math.min(.7,90/(gap+35)));
    const bar = point.pasted ? 8 : Math.max(1.5,Math.min(3,w/(shown.length*2)));
    ctx.fillStyle=point.pasted ? "#e3b341" : "#58a6ff";
    ctx.fillRect(x-bar/2,baseline-Math.round(h*amp),bar,Math.round(h*amp));
  }
  const axis = Array.from({length:5},(_,i)=>{
    const label = document.createElement("span");
    label.textContent = i ? (span*i/4000).toFixed(span===1000?2:1)+"s" : "0s";
    return label;
  });
  $("axis").replaceChildren(...axis);
}
new ResizeObserver(plot).observe($("plot"));

function metrics(steps, info) {
  shown=steps;
  $("count").textContent=steps.length;
  const seconds = ((steps.at(-1)?.at_ms || 0)/1000).toFixed(1);
  const percent = (info?.paste_bp || 0)/100;
  const number = (id,n,unit) => {
    const u=document.createElement("small");
    u.textContent=unit;
    $(id).replaceChildren(String(n),u);
  };
  number("elapsed",seconds,"s");
  number("percent",percent,"%");
  $("deleted").textContent = info?.deleted_chars ?? steps.reduce((n,s)=>n+s.deleted,0);
  $("charcount").textContent = lengthOf(mode==="import"?body:editor.value)+" 字符";
  const chain=$("chain");
  chain.replaceChildren();
  if (!steps.length) chain.textContent="等待首个编辑检查点";
  for(const [i,s] of steps.slice(-5).entries()){
    if(i){
      const connector=document.createElement("span");
      connector.className="connector";
      chain.append(connector);
    }
    const node=document.createElement("span"), hash=document.createElement("b");
    node.className="node";
    hash.textContent=s.link.slice(0,7);
    node.title=s.link;
    node.append(hash,"#"+String(steps.length-Math.min(steps.length,5)+i+1).padStart(3,"0"));
    chain.append(node);
  }
  plot();
}

const verdicts = {
  VERIFIED_INCREMENTAL:["增量演化已验证","shield","ok"],
  MIXED_WITH_QUOTES:["增量写作含粘贴","shield","ok"],
  BURST_INJECTION:["集中输入特征","paste","warn"],
  MECHANICAL_PACING:["机械匀速特征","bot","warn"],
  TAMPERED:["验真未通过","rejected","bad"],
  INSUFFICIENT_EVIDENCE:["增量证据不足","pulse","waiting"],
  RECORDING:["正在记录","pulse","waiting"],
  REPLAY:["回放中","pulse","waiting"],
  ERROR:["记录已暂停","no","bad"],
  PENDING:["等待验真","pulse","waiting"]
};
function verdict(code, checks={}) {
  const [name,symbol,state]=verdicts[code];
  $("result").dataset.state=state;
  $("verdicticon").replaceChildren(icon(symbol));
  $("verdict").textContent=checks.body===false && checks.chain && checks.signature?"正文与凭证不符":name;
  $("code").textContent=code;
  for (const [id,key] of [["body","body"],["chaincheck","chain"],["signature","signature"]]) {
    const value = checks[key], el=$(id);
    el.className=value==null?"":value?"ok":"no";
    if(value==null) el.textContent="待核验";
    else el.replaceChildren(icon(el.className),value?"通过":"失败");
  }
}
function beacon(b) {
  $("anchorlabel").textContent=b?.kind || "SIMULATED_BEACON";
  $("anchorinfo").textContent= !b || b.kind==="SIMULATED_BEACON" ? "本地模拟信标 · 无外部授时" : "手动绑定 · 未联网核实";
}
function note(str,bad=false) {
  $("sheetnote").textContent=str;
  $("sheetnote").classList.toggle("alert",bad);
}
function switchTo(name) {
  if (mode==="live" && name!=="live" && live && !editor.readOnly) capture();
  generation++;
  current=null;mode=name;body="";
  $("mode").textContent=name==="live"?"实时记录":name==="import"?"导入核验":"示例回放";
  $("new").hidden=name!=="live";
  editor.readOnly=true;
  editor.value="";
  $("export").disabled=$("save").disabled=$("detail").disabled=true;
  document.querySelectorAll("nav button").forEach(b=>b.setAttribute("aria-pressed",(b.dataset.scene||"live")===name));
  note("");
  metrics([]);
  verdict("PENDING");
  return generation;
}
function present(report,text) {
  const record=report.record;
  current=report;body=text;
  if (mode!=="live") editor.value=text;
  $("detail").disabled=false;
  $("save").disabled=false;
  $("export").disabled=!record || !report.checks.signature;
  metrics(record?.steps || [],report.summary);
  verdict(report.verdict,report.checks);
  beacon(report.beacon.kind?report.beacon:null);
  if(!report.valid) note(mode==="tamper"?"签发后改动了 1 个数字 · 7 → 9":report.reasons[0],true);
  else if(report.verdict==="MIXED_WITH_QUOTES") note(report.reasons[0]);
  else if(mode==="import") note(report.source==="REPLAY"?"预设回放凭证":"现场记录凭证");
  else if(mode==="live") note("已签发并核验");
  else note("预设事件 · 加速回放");
}
async function check(record,text) {
  return api("verify",{credential:JSON.stringify(record),text});
}
function animate(edits,record,ticket) {
  let index=0,chars=[];
  const duration=record.summary.duration_ms;
  const start=performance.now();
  return new Promise(resolve=>{
    function frame(now) {
      if(ticket!==generation) return resolve();
      const before=index;
      const until=duration*Math.min(1,(now-start)/1850);
      while(index<edits.length && edits[index].at_ms<=until) {
        const e=edits[index++];
        chars.splice(e.start,e.end-e.start,...Array.from(e.text));
      }
      if(before!==index) {
        editor.value=chars.join("");
        metrics(record.steps.slice(0,index),index===edits.length?record.summary:null);
      }
      if(index===edits.length) setTimeout(resolve,220);
      else requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  });
}
async function scene(name,instant=false) {
  const ticket=switchTo(name);
  verdict("REPLAY");
  try {
    const {events,record,text}=await api("scene",{name});
    if(ticket!==generation)return;
    beacon(record.beacon);
    note("正在回放预设事件…");
    if(!instant && !matchMedia("(prefers-reduced-motion: reduce)").matches)
      await animate(events,record,ticket);
    if(ticket!==generation)return;
    const report=await check(record,text);
    if(ticket===generation)present(report,text);
  }catch(e){if(ticket===generation){verdict("ERROR");toast(e.message);}}
}
document.querySelectorAll("[data-scene]").forEach(b=>b.onclick=()=>scene(b.dataset.scene));

// Event positions are Unicode code points. A textarea exposes UTF-16 offsets.
let composing=false, before=null;
const where = pos => lengthOf(editor.value.slice(0,pos));
function delta(old,value,selection) {
  const a=Array.from(old), b=Array.from(value);
  let start=0, end=a.length, tail=b.length;
  if(selection){
    const [from,to]=selection;
    const after=b.length-a.length+to;
    if (after>=from && a.slice(0,from).join("")===b.slice(0,from).join("")
        && a.slice(to).join("")===b.slice(after).join(""))
      return {start:from,end:to,text:b.slice(from,after).join("")};
  }
  while(start<end && start<tail && a[start]===b[start]) start++;
  while(end>start && tail>start && a[end-1]===b[tail-1]) {end--;tail--;}
  return {start,end,text:b.slice(start,tail).join("")};
}
function recording(s) {
  current=null;
  $("detail").disabled=true;
  $("export").disabled=!s.text || !!s.error;
  $("save").disabled=!s.text;
  verdict(s.error?"ERROR":"RECORDING");
  note(s.error || "导出凭证时签发并验真",!!s.error);
  metrics(s.steps,s.summary);
}
function sendEdit(op,change) {
  const s=live, now=performance.now();
  s.zero ??= now;
  s.version++;
  s.exported=false;
  s.last=null;
  const event={op,...change,at_ms:Math.round(now-s.zero)};
  const visible=()=>mode==="live" && s===live;
  if(visible()) recording(s);
  s.queue=s.queue.then(async()=>{
    if(s.error || s!==live) return;
    const ack=await api("edit",{token:s.token,count:s.steps.length,events:[event]});
    s.steps.push(...ack.steps);
    s.summary=ack.summary;
    if(visible()) metrics(s.steps,s.summary);
  }).catch(e=>{
    s.error=e.message;
    if(visible()) {recording(s);toast(e.message);}
  });
}
function capture(type="") {
  if(mode!=="live" || !live || editor.readOnly || composing) return;
  const paste=/Paste|Drop|Yank/i.test(type);
  const old=live.text, value=editor.value;
  if(old!==value || (paste && before && before[1]>before[0])) {
    const change=delta(old,value,before);
    live.text=value;
    sendEdit(!change.text?"delete":paste?"paste":"type",change);
  }
  before=null;
  live.cursor=where(editor.selectionStart);
}
function moved() {
  if(mode!=="live" || !live || editor.readOnly || composing) return;
  const pos=where(editor.selectionStart);
  if (pos!==live.cursor) {
    live.cursor=pos;
    sendEdit("jump",{start:pos,end:pos,text:""});
  }
}
editor.addEventListener("compositionstart",()=>{composing=true;before=[where(editor.selectionStart),where(editor.selectionEnd)];});
editor.addEventListener("compositionend",()=>{composing=false;capture();});
editor.addEventListener("beforeinput",e=>{
  if(!composing && !e.isComposing) {
    const a=where(editor.selectionStart), b=where(editor.selectionEnd);
    // Account for repeated adjacent characters around a collapsed caret.
    if(a===b && e.inputType==="deleteContentBackward") before=[Math.max(0,a-1),b];
    else if(a===b && e.inputType==="deleteContentForward") before=[a,Math.min(lengthOf(editor.value),b+1)];
    else before=[a,b];
  }
});
editor.addEventListener("input",e=>{if(!e.isComposing)capture(e.inputType);});
editor.addEventListener("pointerup",moved);
editor.addEventListener("keyup",e=>{if(/^(Arrow|Home|End|Page)/.test(e.key))moved();});

function showLive() {
  switchTo("live");
  editor.value=live.text;
  editor.readOnly=false;
  composing=false;before=null;
  editor.focus();
  editor.setSelectionRange(editor.value.length,editor.value.length);
  live.cursor=lengthOf(live.text);
  beacon(live.beacon);
  if(live.last?.version===live.version)present(live.last.report,live.text);
  else recording(live);
}
async function start(b) {
  const old=live;
  const session=await api("start",{beacon:b});
  if($("settings").open) $("settings").close();
  if(old) api("close",{token:old.token}).catch(()=>{});
  live={...session,steps:[],queue:Promise.resolve(),text:"",cursor:0,version:0,exported:false};
  showLive();
}
$("live").onclick=async()=>{
  if(mode==="live"){editor.focus();return;}
  if(live)return showLive();
  $("live").disabled=true;
  try{await start(null);}catch(e){toast(e.message);}finally{$("live").disabled=false;}
};
$("anchor").onclick=$("new").onclick=()=>{
  $("warning").textContent=live?.text?"新建将结束当前自由写作并清空编辑区。请先下载需要保留的正文和凭证。":"新建将从空白文档开始记录。";
  $("settingserror").textContent="";
  $("settings").showModal();
};
$("kind").onchange=()=>$("external").hidden=$("kind").value==="SIMULATED_BEACON";
function hexField(id,optional=false) {
  const v=$(id).value.trim().toLowerCase();
  if(!v && optional)return null;
  if(!/^[0-9a-f]{64}$/.test(v))throw Error("请填写 64 位十六进制值");
  return v;
}
$("create").onclick=async()=>{
  $("create").disabled=true;
  try{
    const kind=$("kind").value;
    const b=kind==="SIMULATED_BEACON"?null:{kind,reference:$("reference").value.trim(),hash:hexField("beaconvalue")};
    await start(b);
  }catch(e){$("settingserror").textContent=e.message;}
  finally{$("create").disabled=false;}
};
$("export").onclick=async()=>{
  const ticket=generation;
  const s=live;
  try {
    if(mode==="live") {
      capture();
      editor.readOnly=true;
      $("export").disabled=true;
      await s.queue;
      if(ticket!==generation)return;
      if(s.error)throw Error(s.error);
      const {record}=await api("issue",{token:s.token,count:s.steps.length,text:s.text});
      const report=await check(record,s.text);
      if(ticket!==generation)return;
      present(report,s.text);
      if(!report.valid)throw Error("校验未通过，未导出");
      s.last={version:s.version,report};
      s.exported=true;
    }
    if(!current?.record) throw Error("尚无可导出的凭证");
    download(JSON.stringify(current.record),".witness.json");
    toast("已导出凭证 · 正文请单独下载");
  } catch(e){toast(e.message);}
  finally{
    if(mode==="live" && generation===ticket) {
      editor.readOnly=false;
      $("export").disabled=!s.text || !!s.error;
    }
  }
};

$("detail").onclick=()=>{
  if(!current)return;
  const r=current.record, s=current.summary;
  $("reason").textContent=current.reasons.join("。");
  const fields=$("fields");
  fields.replaceChildren();
  const add=(key,value)=>{
    const dt=document.createElement("dt"),dd=document.createElement("dd");
    dt.textContent=key;dd.textContent=value;
    fields.append(dt,dd);
  };
  if(r){
    add("来源",r.source==="LIVE"?"LIVE · 现场记录":"REPLAY · 预设回放");
    add("正文 SHA-256",r.body_sha256);
    add("增量链头",r.head);
    add("签名公钥",r.public_key);
    add("Ed25519 签名",r.signature);
    add("信标 · "+r.beacon.kind+" / "+r.beacon.reference,r.beacon.hash);
    add("键入 / 回删 / 跳转",s.typed_chars+" 字符 / "+s.deleted_chars+" 字符 / "+s.jumps+" 次");
    add("键入间隔变异系数",s.interval_cv_bp===null?"样本不足":(s.interval_cv_bp/100)+"%");
    add("粘贴区间 [起点, 终点) · 从 0 计数",r.paste_ranges.length?JSON.stringify(r.paste_ranges):"无");
    for(const [k,label] of [["public_key","独立公钥"],["beacon","外部信标值"]]) {
      const v=current.checks[k];
      add(label,v===null?"未核对":v?"匹配":"不匹配");
    }
  }
  $("recheck").hidden=!r;
  $("details").showModal();
};
let provided=null;
function importer(useCurrent) {
  provided=useCurrent?JSON.stringify(current.record):null;
  $("proofFile").value=$("textFile").value=$("pubpin").value=$("beaconpin").value="";
  $("proofFile").parentElement.hidden=useCurrent;
  $("manual").value=useCurrent?body:"";
  $("importerror").textContent="";
  $("importer").showModal();
}
$("recheck").onclick=()=>{$("details").close();importer(true);};
$("import").onclick=()=>importer(false);
$("textFile").onchange=()=>{if($("textFile").files.length)$("manual").value="";};
$("manual").oninput=()=>$("textFile").value="";
async function readFile(file,mb) {
  if(!file || file.size>mb*1024*1024)throw Error("请选择不超过 "+mb+" MiB 的文件");
  // Preserve a leading BOM and CRLF even when the read-only preview normalizes line breaks.
  return new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer());
}
$("verify").onclick=async()=>{
  $("verify").disabled=true;
  try{
    const credential=provided ?? await readFile($("proofFile").files[0],16);
    const text=$("textFile").files.length ? await readFile($("textFile").files[0],4) : $("manual").value;
    if(!text)throw Error("请选择正文文件或粘贴正文");
    const report=await api("verify",{credential,text,public_key:hexField("pubpin",true),beacon_hash:hexField("beaconpin",true)});
    $("importer").close();
    switchTo("import");
    present(report,text);
  }catch(e){$("importerror").textContent=e.message;}
  finally{$("verify").disabled=false;}
};
window.addEventListener("beforeunload",e=>{
  if(live?.text && (!live.exported || live.savedVersion!==live.version)) {e.preventDefault();e.returnValue=true;}
});
window.addEventListener("pagehide",e=>{
  if(!e.persisted && live)api("close",{token:live.token},true).catch(()=>{});
});
scene("human",true);
