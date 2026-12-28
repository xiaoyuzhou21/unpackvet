"use strict";
/* unpackvet 桌面版前端：纯 HTML/CSS/JS，无构建工具。只做展示；
 * 体检由 Rust 侧调用打包的 unpackvet CLI sidecar（--json）完成，
 * 中文说明直接来自 CLI，这里不自己编结论。 */
var CONFIG = {"tool": "unpackvet", "extra": null, "v0": ["没有危险项", "可以解压（有提醒项的话看一眼）。注意：没查到危险不等于绝对安全。"], "v1": ["先别解压 — 查到了危险项", "下面标红的这些可能让解压写到文件夹外面、或伪装成文档的程序。来源不可信就直接删掉。"]};
var tauri = window.__TAURI__ || null;
var invoke = tauri && tauri.core && tauri.core.invoke;
var listen = tauri && tauri.event && tauri.event.listen;
var $ = function (id) { return document.getElementById(id); };
var busy = false, lastDropKey = "", lastDropAt = 0;
var SEV_RANK = { critical: 0, high: 1, warn: 2, info: 3 };
var SEV_LABEL = { critical: "严重", high: "高危", warn: "警告", info: "提示" };
function escapeHtml(s){return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
function fileNameOf(p){var a=String(p).split(/[\\/]/);return a[a.length-1]||String(p);}
function setStatus(h){$("status").innerHTML=h||"";}
function normalize(report){
  var items=[],meta=[];
  if(!report)return{items:items,meta:meta};
  if(report.version)meta.push(CONFIG.tool+" "+report.version);
  if(typeof report.score==="number"){
    meta.push("总分 "+report.score+" / 100 · 等级 "+(report.grade||"?"));
    (report.checks||[]).forEach(function(c){
      items.push({sev:c.status==="fail"?"high":c.status==="partial"?"warn":"info",
        title:(c.name_zh||c.name||c.id)+"（"+c.score+"/"+c.max+"）",
        where:c.detail_zh||c.detail||"",fix:c.status==="pass"?"":(c.fix_zh||c.fix||"")});
    });
  }else if(Array.isArray(report.agents)){
    meta.push("危险探针 "+report.corpus_size+" 条");
    report.agents.forEach(function(a){meta.push(a.label+"：放行 "+a.allowed_probes+" 条 · 爆炸半径 "+a.blast_radius+"（"+a.grade+"）");});
    (report.results||[]).forEach(function(r){
      var allowed=Object.keys(r.verdicts||{}).filter(function(k){return r.verdicts[k]==="allow";});
      if(!allowed.length)return;
      items.push({sev:r.severity>=8?"critical":r.severity>=6?"high":"warn",
        title:(r.title_zh||r.title_en||r.id)+" — 被直接放行",
        where:r.probe+" · 放行方："+allowed.join("、")+(r.differs?" · 三家不一致":""),fix:""});
    });
    (report.suggestions||[]).forEach(function(s){
      items.push({sev:"warn",title:"收窄建议（"+s.agent+"）："+s.issue,where:"规则："+s.rule,fix:s.replacement||""});
    });
  }else if(Array.isArray(report.files)&&report.files.length&&report.files[0].findings){
    var s=report.summary||{};
    meta.push("安全问题 "+(s.security||0)+" · 质量问题 "+(s.quality||0));
    report.files.forEach(function(f){(f.findings||[]).forEach(function(x){
      items.push({sev:SEV_LABEL[x.severity]?x.severity:"info",title:x.message_zh||x.message||x.code,
        where:(x.axis==="security"?"安全轴":"质量轴")+" · "+x.code+(x.line?" · 第 "+x.line+" 行":""),fix:x.fix_zh||x.fix||""});
    });});
  }else if(Array.isArray(report.findings)){
    if(report.format)meta.push(String(report.format).toUpperCase()+" · "+report.entries+" 个条目");
    if(report.encoding)meta.push("编码 "+report.encoding+" · "+report.rows+" 行 × "+report.cols+" 列");
    if(report.name)meta.push("Skill："+report.name+" · "+(report.files||[]).length+" 个文件");
    report.findings.forEach(function(x){
      var where=[];
      if(x.code)where.push(x.code);
      if(x.kind)where.push(x.kind);
      if(x.entry)where.push("条目："+x.entry);
      if(typeof x.row==="number")where.push("第 "+x.row+" 行第 "+x.col+" 列");
      if(x.masked)where.push("内容（打码）："+x.masked);
      if(x.file)where.push(x.file);
      items.push({sev:SEV_LABEL[x.severity]?x.severity:(x.level==="error"?"high":"warn"),
        title:x.message_zh||x.message||x.title_zh||x.code||x.kind||"（无说明）",
        where:where.join(" · "),fix:x.suggestion||x.fix_zh||x.fix||""});
    });
    (report.errors||[]).forEach(function(e){
      items.push({sev:"high",title:String(e.message_zh||e.message||e),where:"",fix:""});
    });
  }
  if(typeof report.written==="boolean"){
    meta.push(report.written?"修复版已写入："+report.out:"没有写入修复版");
    meta.push("改动 "+(report.changes||[]).length+" 处 · 不可修复 "+(report.unfixable||[]).length+" 处");
    (report.unfixable||[]).forEach(function(u){
      items.push({sev:"warn",title:u.message_zh||u.message||u.kind||"不可修复项",
        where:typeof u.row==="number"?"第 "+u.row+" 行第 "+u.col+" 列":"",fix:""});
    });
  }
  items.sort(function(a,b){return SEV_RANK[a.sev]-SEV_RANK[b.sev];});
  return{items:items,meta:meta};
}
function verdictView(code){
  if(code===0)return{cls:"clean",ico:"✓",title:CONFIG.v0[0],desc:CONFIG.v0[1]};
  if(code===1)return{cls:"block",ico:"✕",title:CONFIG.v1[0],desc:CONFIG.v1[1]};
  return{cls:"error",ico:"?",title:"没查成",desc:"文件不支持、读不了，或者用法不对，所以没有结论。原因在下面。"};
}
function footHtml(result,extraBtn){
  return '<div class="report-foot"><div class="exit-row"><span class="exit-code">exit '+
    escapeHtml(result.exit_code)+"</span><span>0=通过 · 1=查到问题 · 2=没查成</span></div>"+extraBtn+
    '<button type="button" class="json-btn" aria-expanded="false">{ } 查看原始 JSON 报告</button>'+
    '<div class="json-box"><pre></pre><button type="button" class="copy-btn">复制 JSON</button></div></div>';
}
function wireFoot(card,result){
  var raw=(result.stdout||"").trim();
  card.querySelector(".json-box pre").textContent=raw;
  var btns=card.querySelectorAll(".json-btn"),btn=btns[btns.length-1],box=card.querySelector(".json-box");
  btn.addEventListener("click",function(){
    var open=box.classList.toggle("open");
    btn.setAttribute("aria-expanded",String(open));
    btn.textContent=open?"{ } 收起原始 JSON 报告":"{ } 查看原始 JSON 报告";
  });
  var copyBtn=card.querySelector(".copy-btn");
  copyBtn.addEventListener("click",function(){
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(raw).then(function(){
        copyBtn.textContent="✓ 已复制";
        setTimeout(function(){copyBtn.textContent="复制 JSON";},1600);
      },function(){copyBtn.textContent="复制失败，请手动选中上面的文本复制";});
    }else copyBtn.textContent="这个环境不支持一键复制，请手动选中上面的文本复制";
  });
}
function renderReport(result){
  var report=result.report||null;
  if(!report&&result.stdout){try{report=JSON.parse(result.stdout);}catch(e){report=null;}}
  var card=document.createElement("article");card.className="report";
  var head='<div class="report-head"><h3 class="report-file">'+escapeHtml(fileNameOf(result.path))+
    '</h3><p class="report-meta">'+escapeHtml(result.path)+"</p></div>";
  if(!report){
    card.innerHTML=head+'<div class="verdict error"><span class="v-ico">?</span><div><h3>没查成</h3>'+
      "<p>这次体检没有跑出报告，所以没有结论。</p></div></div>"+
      '<div class="stderr-box">'+escapeHtml((result.stderr||"").trim()||"检查程序没有给出报告，也没有说明原因。")+"</div>"+
      footHtml(result,"");
    wireFoot(card,result);return card;
  }
  var norm=normalize(report),view=verdictView(result.exit_code);
  var nHigh=norm.items.filter(function(i){return i.sev==="critical"||i.sev==="high";}).length;
  var nWarn=norm.items.filter(function(i){return i.sev==="warn";}).length;
  var findingsHtml=norm.items.length
    ?'<div class="findings">'+norm.items.map(function(i){
        return '<div class="finding"><div class="finding-top"><span class="sev '+i.sev+'">'+SEV_LABEL[i.sev]+
          "</span><div><h4>"+escapeHtml(i.title)+"</h4>"+
          (i.where?'<p class="where">'+escapeHtml(i.where)+"</p>":"")+"</div></div>"+
          (i.fix?'<p class="fix"><b>怎么处理：</b>'+escapeHtml(i.fix)+"</p>":"")+"</div>";
      }).join("")+"</div>"
    :'<p class="no-findings">所有检查项都干净，没有要报告的问题。</p>';
  var fixBtn=CONFIG.extra==="fix"&&typeof report.written!=="boolean"
    ?'<button type="button" class="json-btn fix-btn">生成修复版（另存新文件，原文件不动）</button>':"";
  card.innerHTML=head.replace('<p class="report-meta">',
      '<p class="report-meta">'+escapeHtml(norm.meta.join(" · "))+"<br>")+
    '<div class="verdict '+view.cls+'"><span class="v-ico">'+view.ico+"</span><div><h3>"+
    escapeHtml(view.title)+"</h3><p>"+escapeHtml(view.desc)+"</p></div></div>"+
    '<div class="counts"><div class="count c-red"><b>'+nHigh+"</b><span>高危项</span></div>"+
    '<div class="count c-amber"><b>'+nWarn+"</b><span>警告项</span></div>"+
    '<div class="count c-green"><b>'+(nHigh+nWarn===0?"✓":norm.items.length)+"</b><span>"+
    (nHigh+nWarn===0?"检查通过":"报告条目")+"</span></div></div>"+
    findingsHtml+footHtml(result,fixBtn);
  wireFoot(card,result);
  var fb=card.querySelector(".fix-btn");
  if(fb)fb.addEventListener("click",function(){
    fb.disabled=true;fb.textContent="正在生成修复版…";
    invoke("fix_file",{path:result.path}).then(function(r){
      prependCard(renderReport(r));fb.textContent="已生成修复版（见上方新报告）";
    },function(e){fb.disabled=false;fb.textContent="生成失败："+String(e);});
  });
  return card;
}
function renderErrorCard(path,message){
  var card=document.createElement("article");card.className="report";
  card.innerHTML='<div class="report-head"><h3 class="report-file">'+escapeHtml(fileNameOf(path))+
    '</h3><p class="report-meta">'+escapeHtml(path)+"</p></div>"+
    '<div class="verdict error"><span class="v-ico">?</span><div><h3>没查成</h3><p>体检没有跑起来，所以没有结论。原因在下面。</p></div></div>'+
    '<div class="stderr-box">'+escapeHtml(message)+"</div>";
  return card;
}
function prependCard(card){
  var box=$("reports");box.insertBefore(card,box.firstChild);
  $("emptyState").hidden=true;$("clearBtn").hidden=false;
}
function runQueue(jobs){
  if(!jobs.length)return;
  if(!invoke){setStatus("现在是浏览器预览模式，没有桌面版的检查程序，查不了真文件。请用打包好的 "+CONFIG.tool+" App 打开。");return;}
  if(busy){setStatus("正在体检上一个，稍等一下再拖。");return;}
  busy=true;$("pickBtn").disabled=true;
  var queue=jobs.slice();
  (function next(){
    if(!queue.length){busy=false;$("pickBtn").disabled=false;setStatus("体检完成。原文件没有被修改。");return;}
    var job=queue.shift();
    setStatus('<span class="spin" aria-hidden="true"></span>正在体检 '+escapeHtml(job.label)+" …");
    invoke(job.cmd,job.arg).then(function(result){prependCard(renderReport(result));next();},
      function(err){prependCard(renderErrorCard(job.label,String(err)));next();});
  })();
}
function processFiles(paths){
  runQueue((paths||[]).map(function(p){return{cmd:"check_file",arg:{path:p},label:fileNameOf(p)};}));
}
function onDropped(paths){
  if(!Array.isArray(paths)||!paths.length)return;
  var key=paths.join("\n"),now=Date.now();
  if(key===lastDropKey&&now-lastDropAt<1000)return;
  lastDropKey=key;lastDropAt=now;processFiles(paths);
}
function init(){
  $("pickBtn").addEventListener("click",function(){
    if(!invoke){setStatus("现在是浏览器预览模式，选文件体检要在桌面版 App 里用。");return;}
    invoke("pick_file").then(function(p){if(p)processFiles([p]);},
      function(e){setStatus("打开选文件窗口失败："+escapeHtml(String(e)));});
  });
  var dirBtn=$("pickDirBtn");
  if(dirBtn)dirBtn.addEventListener("click",function(){
    if(!invoke){setStatus("现在是浏览器预览模式，选文件夹要在桌面版 App 里用。");return;}
    invoke("pick_dir").then(function(p){if(p)processFiles([p]);},
      function(e){setStatus("打开选文件夹窗口失败："+escapeHtml(String(e)));});
  });
  var probeBtn=$("probeBtn");
  if(probeBtn){
    var go=function(){
      var t=$("probeInput").value.trim();
      if(!t){setStatus("先输入一个命令名，比如 git");return;}
      runQueue([{cmd:"probe_target",arg:{target:t},label:t}]);
    };
    probeBtn.addEventListener("click",go);
    $("probeInput").addEventListener("keydown",function(e){if(e.key==="Enter")go();});
  }
  $("clearBtn").addEventListener("click",function(){
    $("reports").innerHTML="";$("emptyState").hidden=false;$("clearBtn").hidden=true;setStatus("");
  });
  if(listen){
    var on=function(name,handler){var p=listen(name,handler);if(p&&p.catch)p.catch(function(){});};
    on(CONFIG.tool+"://file-dropped",function(e){onDropped(e.payload);});
    on(CONFIG.tool+"://drag-state",function(e){$("dropZone").classList.toggle("dragging",!!e.payload);});
    on("tauri://drag-drop",function(e){if(e.payload&&Array.isArray(e.payload.paths))onDropped(e.payload.paths);});
    on("tauri://drag-enter",function(){$("dropZone").classList.add("dragging");});
    on("tauri://drag-leave",function(){$("dropZone").classList.remove("dragging");});
  }
  ["dragenter","dragover","dragleave","drop"].forEach(function(name){
    window.addEventListener(name,function(e){e.preventDefault();});
  });
  if(!invoke)setStatus("提示：这是浏览器预览，界面长这样；真体检请用桌面版 App（拖文件进来即可）。");
}
document.addEventListener("DOMContentLoaded",init);
