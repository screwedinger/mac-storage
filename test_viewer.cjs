// Dependency-free logic smoke test using a minimal DOM stand-in. Not a browser/layout test.
const fs=require('fs'),vm=require('vm'),assert=require('assert/strict'),os=require('os'),path=require('path'),cp=require('child_process');
class Node{
 constructor(tag='div'){this.tagName=tag;this.children=[];this.style={};this.dataset={};this.attrs={};this._text="";this.className="";this.listeners={};this.classList={add:s=>this.className+=' '+s,remove:s=>this.className=this.className.split(' ').filter(x=>x!==s).join(' ')}}
 append(...xs){for(let x of xs)this.children.push(x instanceof Node?x:Object.assign(new Node('#text'),{_text:String(x)}))}
 replaceChildren(...xs){this.children=[];this._text="";this.append(...xs)}
 set textContent(x){this._text=String(x);this.children=[]}get textContent(){return this._text+this.children.map(x=>x.textContent).join("")}
 get firstChild(){return this.children[0]} get lastChild(){return this.children.at(-1)}
 setAttribute(k,v){this.attrs[k]=String(v)} addEventListener(k,v){this.listeners[k]=v} 
 querySelector(s){return this.find(n=>n.tagName===s)[0]||null} find(pred){return [...(pred(this)?[this]:[]),...this.children.flatMap(n=>n.find(pred))]}
 focus(){}click(){this.onclick?.();this.listeners.click?.()}
}
const ids={}; const document={getElementById:k=>ids[k]??=new Node(),documentElement:new Node('html'),createElement:t=>new Node(t),createElementNS:(_,t)=>new Node(t),createTextNode:t=>Object.assign(new Node('#text'),{_text:String(t)}),addEventListener:()=>{},querySelector:()=>null,activeElement:null};
const html=fs.readFileSync(path.join(__dirname,'viewer.html'),'utf8');let js=html.match(/<script>([\s\S]*?)<\/script>/)[1];
js=js.replace(/render\(\);\s*\}\)\(\);/, 'globalThis.t={loadFiles,go,validate,childItems,chooseNode,setExplorerView,switchReport,current,data,squarify,details,close};render();})();');
vm.runInNewContext(js,{document,Node,window:{scrollTo(){}},console,clearTimeout(){},setTimeout(){return 1},navigator:{clipboard:{writeText(){}}},globalThis:globalThis});
async function main(){
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'storage-test-'));
try{
const fixture=path.join(tmp,'disk');
fs.mkdirSync(path.join(fixture,'Users','synthetic','Library','Caches','demo'),{recursive:true});
fs.mkdirSync(path.join(fixture,'Users','synthetic','Desktop'),{recursive:true});
fs.writeFileSync(path.join(fixture,'Users','synthetic','Desktop','demo.bin'),Buffer.alloc(16384,1));
fs.writeFileSync(path.join(fixture,'Users','synthetic','Library','Caches','demo','cache.bin'),Buffer.alloc(32768,2));
const d=JSON.parse(cp.execFileSync(process.env.PYTHON||'python3',[path.join(__dirname,'audit.py'),'--root',fixture,'--tree-min-mib','0','--progress','0','--json','-'],{encoding:'utf8',stdio:['ignore','pipe','ignore']}));
const size=JSON.stringify(d).length;
assert.ok(Object.values(t.validate(d).checks).every(Boolean),JSON.stringify(t.validate(d).checks));
await t.loadFiles([{name:'synthetic-local.json',size:size,text:async()=>JSON.stringify(d)}]);
assert.equal(t.current().name,'synthetic-local.json');
for(const section of ['overview','explorer','apps','files','cleanup','dev','performance','compare']){
 t.go(section);console.log(section,ids.content.textContent.length,ids.content.find(n=>n.tagName==='h1')[0]?.textContent);assert.ok(ids.content.textContent.length>100)
}
t.go('explorer');
for(const child of d.tree.children.slice(0,10)){t.chooseNode(child.path);const items=t.childItems(child);for(const k of ['allocated_bytes','logical_bytes'])assert.equal(items.reduce((s,x)=>s+x[k],0),child[k]);}
t.setExplorerView('hierarchy');t.setExplorerView('categories');t.setExplorerView('treemap');
const rects=t.squarify(t.childItems(d.tree),1000,440,'allocated_bytes');assert.ok(rects.every(x=>x.w>0&&x.h>0&&x.x>=0&&x.y>=0));assert.ok(Math.abs(rects.reduce((s,x)=>s+x.w*x.h,0)-440000)<1);
const second=JSON.parse(JSON.stringify(d));second.timestamp_utc='2027-01-01T00:00:00Z';second.performance.scan_seconds+=5;
await t.loadFiles([{name:'synthetic-comparison.json',size:size,text:async()=>JSON.stringify(second)}]);t.go('compare');assert.ok(ids.content.textContent.includes('Performance comparison'));console.log('Compare pair OK'); 
assert.throws(()=>t.validate({schema_version:1}),/Unsupported/);
second.scope.profile='cleanup';
second.timestamp_utc='2027-01-02T00:00:00Z';
await t.loadFiles([{name:'different-scope.json',size:size,text:async()=>JSON.stringify(second)}]);t.go('compare');
assert.ok(ids.content.textContent.includes('not directly comparable'));
console.log('all checks passed');
}finally{fs.rmSync(tmp,{recursive:true,force:true})}
}
main().catch(e=>{console.error(e);process.exit(1)})
