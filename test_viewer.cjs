// Dependency-free logic smoke test using a minimal DOM stand-in. Not a browser/layout test.
const fs=require('fs'),vm=require('vm'),assert=require('assert/strict'),os=require('os'),path=require('path'),cp=require('child_process');
class Node{
 constructor(tag='div'){this.tagName=tag;this.children=[];this.style={setProperty(k,v){this[k]=v}};this.dataset={};this.attrs={};this._text="";this.className="";this.listeners={};this.classList={add:s=>this.className+=' '+s,remove:s=>this.className=this.className.split(' ').filter(x=>x!==s).join(' ')}}
 append(...xs){for(let x of xs)this.children.push(x instanceof Node?x:Object.assign(new Node('#text'),{_text:String(x)}))}
 replaceChildren(...xs){this.children=[];this._text="";this.append(...xs)}
 set textContent(x){this._text=String(x);this.children=[]}get textContent(){return this._text+this.children.map(x=>x.textContent).join("")}
 get firstChild(){return this.children[0]} get lastChild(){return this.children.at(-1)}
 setAttribute(k,v){this.attrs[k]=String(v)} getAttribute(k){return this.attrs[k]??null} querySelectorAll(s){return this.find(n=>n.tagName===s)} addEventListener(k,v){this.listeners[k]=v} 
 querySelector(s){return this.find(n=>n.tagName===s)[0]||null} find(pred){return [...(pred(this)?[this]:[]),...this.children.flatMap(n=>n.find(pred))]}
 focus(){}click(){this.onclick?.();this.listeners.click?.()}
}
const ids={}; const document={getElementById:k=>ids[k]??=new Node(),documentElement:new Node('html'),createElement:t=>new Node(t),createElementNS:(_,t)=>new Node(t),createTextNode:t=>Object.assign(new Node('#text'),{_text:String(t)}),addEventListener:()=>{},querySelector:()=>null,activeElement:null};
const html=fs.readFileSync(path.join(__dirname,'viewer.html'),'utf8');let js=html.match(/<script>([\s\S]*?)<\/script>/)[1];
js=js.replace('const historyReady=restoreHistory();', 'const historyReady=restoreHistory();globalThis.t={loadFiles,go,validate,childItems,chooseNode,setExplorerView,switchReport,current,data,squarify,details,close,historyReady,syncLocalReports,refreshPower,priorScan,freeDelta,diffRows,forgetReport,clearHistory,toggleRemember,scanKey,chronological,historyStatus,restoreHistory,apfsComparable,periodRows,refreshLive,reportMeasurement,showSavePanel,checkpointDiff,refreshTelemetry,setHistoryView:v=>{historyView=v;go("history")},refreshOverview,chartTicks,signalChart,setOverviewTrend:v=>{overviewTrendMode=v;go("overview")},setTheme};');
// Minimal IndexedDB stand-in verifies transaction sequencing, not browser storage behavior.
const stores=new Map([["reports",new Map()],["settings",new Map()]]);
const db={objectStoreNames:{contains:n=>stores.has(n)},transaction(name,mode){const tx={objectStore(){const m=stores.get(name);function op(fn){const req={};queueMicrotask(()=>{try{req.result=fn();tx.oncomplete?.()}catch(e){tx.error=e;tx.onerror?.()}});return req}return {get:k=>op(()=>m.get(k)),getAll:()=>op(()=>[...m.values()]),put:(v,k)=>op(()=>{m.set(k??v.key,structuredClone(v));return k??v.key}),delete:k=>op(()=>m.delete(k)),clear:()=>op(()=>m.clear())}}};return tx}};
const indexedDB={open(){const r={};queueMicrotask(()=>{r.result=db;r.onsuccess?.()});return r}};
function boot(storage=indexedDB,extra={}){vm.runInNewContext(js,{document,Node,indexedDB:storage,TextEncoder,window:{scrollTo(){}},console,clearTimeout(){},setTimeout(){return 1},setInterval(){return 1},confirm:()=>true,navigator:{clipboard:{writeText(){}}},globalThis:globalThis,...extra})}boot();
async function main(){
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'storage-test-'));
try{
const fixture=path.join(tmp,'disk');
fs.mkdirSync(path.join(fixture,'Users','synthetic','Library','Caches','demo'),{recursive:true});
fs.mkdirSync(path.join(fixture,'Users','synthetic','Desktop'),{recursive:true});
fs.writeFileSync(path.join(fixture,'Users','synthetic','Desktop','demo.bin'),Buffer.alloc(16384,1));
fs.writeFileSync(path.join(fixture,'Users','synthetic','Library','Caches','demo','cache.bin'),Buffer.alloc(32768,2));
const d=process.env.REPORT_FILE?JSON.parse(fs.readFileSync(process.env.REPORT_FILE,'utf8')):JSON.parse(cp.execFileSync(process.env.PYTHON||'python3',[path.join(__dirname,'audit.py'),'--root',fixture,'--tree-min-mib','0','--progress','0','--json','-'],{encoding:'utf8',stdio:['ignore','pipe','ignore']}));
// Make deterministic timestamps and APFS quantities for comparison.
if(!process.env.REPORT_FILE){d.timestamp_utc='2026-12-29T00:00:00Z';d.apfs.container_capacity_bytes=250e9;d.apfs.container_free_bytes=20e9;}
d.applications.push({name:"Test app",allocated_bytes:0,logical_bytes:0,entries:0,components:[]});d.power={available:true,timestamp_utc:d.timestamp_utc,charge_percent:80,cycle_count:72,maximum_capacity_percent:94,system_load_watts:4.5,external_power:true,charging:false};
const size=JSON.stringify(d).length;
assert.ok(Object.values(t.validate(d).checks).every(Boolean),JSON.stringify(t.validate(d).checks));
await t.loadFiles([{name:'synthetic-local.json',size:size,text:async()=>JSON.stringify(d)}]);
assert.equal(t.current().name,'synthetic-local.json');
for(const section of ['overview','explorer','apps','files','cleanup','duplicates','performance','compare','history','insights','powerView','fileBrowser']){
 t.go(section);console.log(section,ids.content.textContent.length,ids.content.find(n=>n.tagName==='h1')[0]?.textContent);assert.ok(ids.content.textContent.length>100)
}
ids.railToggle.click();assert.equal(ids.railToggle.attrs['aria-expanded'],'false');ids.railToggle.click();assert.equal(ids.railToggle.attrs['aria-expanded'],'true');
t.go('explorer');
for(const child of d.tree.children.slice(0,10)){t.chooseNode(child.path);const items=t.childItems(child);for(const k of ['allocated_bytes','logical_bytes'])assert.equal(items.reduce((s,x)=>s+x[k],0),child[k]);}
t.setExplorerView('hierarchy');t.setExplorerView('categories');t.setExplorerView('treemap');
const rects=t.squarify(t.childItems(d.tree),1000,440,'allocated_bytes');assert.ok(rects.every(x=>x.w>0&&x.h>0&&x.x>=0&&x.y>=0));assert.ok(Math.abs(rects.reduce((s,x)=>s+x.w*x.h,0)-440000)<1);
const second=JSON.parse(JSON.stringify(d));second.timestamp_utc=new Date(Date.parse(d.timestamp_utc)+86400000).toISOString();second.performance.scan_seconds+=5;second.apfs.container_free_bytes+=8e9;
await t.loadFiles([{name:'synthetic-comparison.json',size:size,text:async()=>JSON.stringify(second)}]);t.go('compare');assert.ok(ids.content.textContent.includes('Performance comparison'));assert.equal(t.freeDelta(second,d),8e9);assert.ok(ids.content.textContent.includes('8 GB'));assert.equal(t.priorScan(),0);console.log('Compare pair OK');
const sampleA={...t.reportMeasurement(d),timestamp_utc:"2026-11-15T12:00:00Z",cycles:100,free:20e9};
const sampleB={...sampleA,timestamp_utc:"2026-12-15T12:00:00Z",cycles:115,free:30e9};
const period=t.periodRows([sampleA,sampleB],"month",sampleB);assert.equal(period[0].cycleDelta,15);assert.equal(period[0].rate,15);assert.equal(period[0].free,10e9);assert.equal(period[1].cycleDelta,null);

t.go('overview');assert.ok(ids.content.textContent.includes('8 GB'));assert.ok(ids.content.textContent.includes('Your files & media'));assert.ok(ids.content.textContent.includes('AI storage'));t.go('history');assert.ok(ids.content.textContent.includes('8 GB'));assert.equal(stores.get('reports').size,2);
// Simulate reopening the HTML with the same persistent browser store.
boot();await t.historyReady;assert.equal(t.chronological().length,2);assert.equal(t.current().name,'synthetic-comparison.json');assert.equal(t.priorScan()>=0,true);
await t.loadFiles([{name:'copied.json',size:size,text:async()=>JSON.stringify(second)}]);assert.equal(stores.get('reports').size,2);assert.equal(t.chronological().length,2);
let rows=t.diffRows([{category:'only-new',allocated_bytes:3}],[{category:'only-old',allocated_bytes:7}],'category',true);assert.equal(rows[0].delta,-7);assert.equal(rows[1].delta,3);assert.equal(t.diffRows([],[{path:'file',allocated_bytes:4}],'path')[0].delta,null);
 
assert.throws(()=>t.validate({schema_version:1}),/Unsupported/);
second.scope.profile='cleanup';
second.timestamp_utc=new Date(Date.parse(d.timestamp_utc)+172800000).toISOString();
await t.loadFiles([{name:'different-scope.json',size:size,text:async()=>JSON.stringify(second)}]);t.go('compare');
assert.ok(ids.content.textContent.includes('not directly comparable'));
// Test archive import deduplication, pause/resume, remove, clear.
const archive={format:"storage-atlas-history",version:1,reports:[{name:"old.json",data:d}]};
await t.loadFiles([{name:"archive.json",size:JSON.stringify(archive).length,text:async()=>JSON.stringify(archive)}]);assert.equal(t.chronological().length,3);
await t.toggleRemember();assert.ok(t.historyStatus().includes('paused'));assert.equal(stores.get('settings').get('remember'),false);
await t.forgetReport(2);assert.equal(stores.get('reports').size,2);
await t.toggleRemember();assert.ok(t.historyStatus().includes('on'));assert.equal(stores.get('settings').get('remember'),true);
await t.clearHistory();assert.equal(stores.get('reports').size,0);assert.equal(t.chronological().length,0);
// A browser that denies IndexedDB must still permit imports for this session.
boot(null);await t.historyReady;assert.ok(t.historyStatus().includes('Session only'));await t.loadFiles([{name:'fallback.json',size:size,text:async()=>JSON.stringify(d)}]);assert.equal(t.current().name,'fallback.json');assert.equal(stores.get('reports').size,0);
// Local-server mode: automatically restore a report and refresh a newly discovered one.
d.file_index={entries:1};const remote=[{id:"a",name:"first.json",bytes:size,timestamp_utc:d.timestamp_utc}],items={a:d};
const cp1={id:"abc",timestamp_utc:d.timestamp_utc,label:"Before cleanup",sections:["storage","folder"],data:{storage:{total_bytes:250e9,available_bytes:20e9},folder:{path:"/test/models",allocated_bytes:8e9,logical_bytes:8e9,files:2,errors:0}}};
const cp2={...cp1,id:"def",timestamp_utc:new Date(Date.parse(d.timestamp_utc)+5000).toISOString(),label:"After cleanup",data:{storage:{total_bytes:250e9,available_bytes:28e9},folder:{path:"/test/models",allocated_bytes:0,logical_bytes:0,files:0,errors:0}}};
const tele={status:{enabled:true,recording:true,can_control:true,last_sample_utc:d.timestamp_utc,database_bytes:4096,interval_seconds:5},samples:2,bucket_seconds:5,points:[{ts:1760000000,session:"a",system_load_watts:4,free_bytes:20e9},{ts:1760000005,session:"a",system_load_watts:8,free_bytes:28e9}]};
let liveTick=0;const requests=[];const fakeFetch=async path=>{requests.push(path);return ({ok:true,json:async()=>path==="api/capabilities"?{api_version:9,checkpoints:true,telemetry:true,snapshot:false,trash:false}:path.startsWith("api/checkpoints?")?{items:[cp2,cp1],total:2,limit:100,offset:0}:path.startsWith("api/telemetry?")?tele:path==="api/reports"?{reports:remote}:path==="api/power"?{...d.power,timestamp_utc:new Date().toISOString(),charge_percent:21,system_load_watts:7.74,battery_power_watts:-7.74,external_power:false}:path.startsWith("api/live")?{volume:{available_bytes:20e9,total_bytes:250e9,live_index_allocated_bytes:1024},watch:{available:true,path:"/System/Volumes/Data",state:"ready",result:{files:4,allocated_bytes:8192,errors:0,skipped_mounts:0,timestamp_utc:d.timestamp_utc,comparison:null},next_scan_seconds:25},power:d.power,timestamp_utc:new Date(Date.now()+Math.min(liveTick++,2)*5000).toISOString()}:path.startsWith("api/duplicate-scan/")?{state:"completed",result:{groups:[],hashed:0,skipped:0,redundant_logical_bytes:0}}:path.startsWith("api/files/")?{count:1,allocated:8192,logical:8192,rows:[{id:1,path:"/test/sample.mp4",extension:"mp4",kind:"Video",allocated:8192,logical:8192,mtime:1000000,category:"Movies"}]}:items[path.split("/").at(-1)]})};
boot(null,{location:{protocol:"http:",hostname:"127.0.0.1",pathname:"/abcdefghijklmnopqrstuvwxyz/"},fetch:fakeFetch});await t.historyReady;
assert.equal(t.current().name,"first.json");assert.ok(t.historyStatus().includes("Local report folder"));
await t.refreshOverview();await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("Live filesystem measurement"),ids.content.textContent);assert.ok(ids.content.textContent.includes("20 GB"));assert.ok(requests.includes("api/live"));assert.ok(!requests.some(x=>x.startsWith("api/live?watch")), "Overview must never start a metadata traversal");
t.setOverviewTrend("recorded");await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("Latest recorded availability"));assert.ok(ids.content.textContent.includes("28 GB"));
t.setOverviewTrend("checkpoints");await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("Across recent comparable checkpoints"));assert.ok(ids.content.textContent.includes("8 GB"));
t.setOverviewTrend("snapshots");assert.ok(ids.content.textContent.includes("Saved APFS inventory"));
t.setTheme("light");assert.equal(document.documentElement.dataset.theme,"light");t.setTheme("dark");

const newer=JSON.parse(JSON.stringify(d));newer.timestamp_utc=new Date(Date.parse(d.timestamp_utc)+86400000).toISOString();items.b=newer;remote.unshift({id:"b",name:"newer.json",bytes:size,timestamp_utc:newer.timestamp_utc});
await t.syncLocalReports();assert.equal(t.current().name,"newer.json");assert.equal(t.chronological().length,2);t.go("fileBrowser");await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("sample.mp4"),ids.content.textContent);
const sort=ids.content.find(n=>n.tagName==="button"&&n.textContent==="Allocated ↓")[0];assert.ok(sort);sort.click();await new Promise(setImmediate);assert.ok(requests.at(-1).includes("sort=allocated")&&requests.at(-1).includes("direction=asc"),requests.at(-1));assert.ok(ids.content.find(n=>n.tagName==="th"&&n.attrs["aria-sort"]==="ascending").length);
const more=ids.content.find(n=>n.tagName==="details"&&n.textContent.includes("More filters & sorting"))[0];assert.ok(more);assert.equal(more.open,false);
t.go("powerView");await t.refreshPower();await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("Cycle count"),ids.content.textContent);
assert.ok(ids.content.textContent.includes("Live controller reading"),ids.content.textContent);assert.ok(ids.content.textContent.includes("21%"));assert.ok(ids.content.textContent.includes("7.74 W"));
ids.content.find(n=>n.tagName==="button"&&n.textContent==="Saved snapshot")[0].click();assert.ok(ids.content.textContent.includes("80%"));
ids.content.find(n=>n.tagName==="button"&&n.textContent==="Live")[0].click();await t.refreshPower();assert.ok(ids.content.textContent.includes("21%"));
const ticks=t.chartTicks(295,295,1);assert.ok(ticks.every(Number.isInteger)&&new Set(ticks).size===ticks.length&&ticks.includes(295));
const now=Date.now(),graph=t.signalChart(Array.from({length:50},(_,i)=>({time:now+i*5000,watts:5+i*.01})),"watts",v=>v.toFixed(1)+" W");assert.equal(graph.find(n=>n.tagName==="circle"&&n.attrs.class==="point").length,1);assert.equal(graph.find(n=>n.tagName==="circle"&&n.attrs.class==="point-hit").length,49);
const gap=t.signalChart([0,5,100,105].map(i=>({time:now+i*1000,watts:4+i/100})),"watts",v=>v.toFixed(1)+" W",false,20);assert.equal(gap.find(n=>n.tagName==="path"&&n.attrs.class==="series").length,2);
t.go("live");await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("Live changes"),ids.content.textContent);assert.ok(ids.content.textContent.includes("Entire internal disk"));assert.ok(ids.content.textContent.includes("Baseline recorded"));assert.equal(ids.content.find(n=>n.className.split(" ").includes("overview-hero")).length,0);assert.ok(ids.content.find(n=>n.className.includes("custom-watch")&&n.className.includes("hidden")).length);assert.ok(!ids.content.textContent.includes("Ollama model store"));await t.refreshLive();assert.ok(ids.content.find(n=>n.tagName==="svg").length>=2);t.go("duplicates");await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("No identical groups found"));t.go("powerView");assert.ok(ids.content.textContent.includes("Battery degradation"));t.go("apps");assert.ok(ids.content.textContent.includes("Application storage history"));
t.setHistoryView("checkpoints");await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("Before cleanup"));assert.ok(ids.content.textContent.includes("After cleanup"));assert.ok(ids.content.textContent.includes("8 GB"));
assert.equal(t.checkpointDiff(cp1,cp2).find(x=>x.label==="Allocated · folder").delta,"−7.45 GiB");
const other=structuredClone(cp2);other.data.folder.path="/other";assert.equal(t.checkpointDiff(cp1,other).find(x=>x.label==="Allocated · folder").delta,"—");
t.setHistoryView("telemetry");await new Promise(setImmediate);assert.ok(ids.content.textContent.includes("Recorder"));assert.ok(ids.content.textContent.includes("Pause recording"));assert.ok(ids.content.find(n=>n.tagName==="svg").length>0);
t.showSavePanel();assert.ok(ids.drawerContent.textContent.includes("Specific folder"));assert.ok(ids.drawerContent.textContent.includes("Apps, processes & thermal"));t.close();
console.log('All logic, history, archive, local discovery, checkpoint, telemetry and V10.1 UI checks passed');
}finally{fs.rmSync(tmp,{recursive:true,force:true})}
}
main().catch(e=>{console.error(e);process.exit(1)})
