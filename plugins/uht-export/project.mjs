import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {client} from '../client.mjs';
import {rewriteNativeIds} from './identifiers.mjs';

const [exe,map,base,out,depthArg='1']=process.argv.slice(2);
const depth=Number(depthArg);
if(!out||!Number.isInteger(depth)||depth<1||depth>4)
  throw Error('project.mjs PE JMAP RENDERED PROJECT [depth 1..4]');
for(const [a,b] of [[base,out],[out,base]]){
  const rel=path.relative(a,b);
  if(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep))throw Error('Use separate trees');
}
const start=performance.now();
const read=f=>fs.readFileSync(f,'utf8').replace(/^\uFEFF/,'');
const json=f=>JSON.parse(read(f));
const source=path.join(out,'Source'),cache=path.join(out,'_helpers');
const raw=path.join(base,'_analysis');
const evidenceRoot=path.relative(out,base).replaceAll('\\','/');
const {methods,exe:peHash,jmap:mapHash}=json(path.join(raw,'bindings.json'));
async function verify(file,expected){
  const hash=createHash('sha256');
  for await(const buf of fs.createReadStream(file))hash.update(buf);
  if(hash.digest('hex')!==expected)throw Error('Fingerprint mismatch: '+file);
}
await verify(exe,peHash);await verify(map,mapHash);
function save(file,text){
  fs.mkdirSync(path.dirname(file),{recursive:true});
  fs.writeFileSync(file,text);
}
const identity=JSON.stringify({exe:peHash,jmap:mapHash});
const stamp=path.join(out,'identity.json');
if(fs.existsSync(stamp)){
  if(read(stamp)!==identity)throw Error('Project belongs to another binary');
}else{
  if(fs.existsSync(out)&&fs.readdirSync(out).length)throw Error('Choose an empty project directory');
  save(stamp,identity);
}
const manualFile=path.join(out,'manual.json');
if(!fs.existsSync(manualFile))save(manualFile,'{}\n');
const manual=json(manualFile);
const nativeFile=path.join(out,'native-manual.json');
if(!fs.existsSync(nativeFile))save(nativeFile,'{}\n');
const native=json(nativeFile);
const aliasesFile=path.join(out,'native-names.json');
const aliases=fs.existsSync(aliasesFile)?json(aliasesFile):{};
const identifiers=new Set();
for(const [va,a] of Object.entries(aliases)){
  if(!/^0x[a-f0-9]+$/.test(va)||!/^([A-Za-z]\w*)$/.test(a.name??'')||
      /^sub_/i.test(a.name)||identifiers.has(a.name)||!a.note||/[\r\n]/.test(a.note))
    throw Error('Invalid native alias '+va);
  identifiers.add(a.name);
}
const reviews=fs.existsSync(path.join(raw,'review.json'))?json(path.join(raw,'review.json')):{};
const rows=read(path.join(base,'index.tsv')).trimEnd().split(/\r?\n/).slice(1);
const grouped=new Map(),nodes=new Map(),queue=[],used=new Set(),tasks=[];
function refs(text){
  const clean=text.replace(/\/\/[^\n]*|\/\*[^]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g,' ');
  return [...new Set(Array.from(clean.matchAll(/\bsub_([a-f\d]{5,16})\b/gi),m=>'0x'+m[1].toLowerCase()))];
}
function link(from,target){
  if(!/^0x[a-f0-9]+$/.test(target))throw Error('Bad VA '+target);
  let n=nodes.get(target);
  if(!n){
    n={target,level:from.level+1,parents:new Set(),refs:[]};
    nodes.set(target,n);queue.push(n);
  }
  n.parents.add(from);
}
function safe(rel){
  if(!rel||rel.includes('\\')||rel.includes(':')||rel.startsWith('/')||rel.split('/').includes('..'))
    throw Error('Unsafe relative path: '+rel);
  return rel;
}
for(const [id,row] of rows.entries()){
  const [symbol,mode,file,line,,,target,complete,evidence]=row.split('\t');
  if(!line)continue;
  const m=methods[id];
  if(m.type!==symbol||m.file!==file)throw Error('Stale index '+symbol);
  const d=json(path.join(base,safe(evidence)));
  if(d.entry!==(target||m.wrapper))throw Error('Wrong entry '+symbol);
  const patch=manual[symbol];
  if(patch){
    if(!target||mode==='reviewed'||target!==patch.target||patch.wrapper!==m.wrapper||
        !patch.note||!patch.body?.trim())throw Error('Invalid manual review '+symbol);
    used.add(symbol);
  }
  const item={symbol,file:safe(file),line:+line,mode,level:0,target:target||m.wrapper,patch,complete,evidence,
    refs:[...new Set([...refs(d.code),...(patch?.calls??[])])],size:d.code.length,noise:(d.code.match(/\b(?:goto|[re](?:[abcd]x|[sd]i|[bs]p)|r\d+[dbw]?|sub_[a-f\d]+)\b|\bu\d+\[/gi)??[]).length};
  if(!grouped.has(file))grouped.set(file,[]);
  grouped.get(file).push(item);
  if(target&&mode!=='reviewed'&&!patch&&item.noise>=10)tasks.push(item);
}
for(const k of Object.keys(manual))if(!used.has(k))throw Error('Unused manual review '+k);
const outputs=new Map(),roots=[];
for(const rel of fs.readdirSync(base,{recursive:true}).sort()){
  const file=rel.replaceAll('\\','/');
  if(!/\.(h|cpp|cs)$/i.test(file)||file.startsWith('_analysis/'))continue;
  const lines=read(path.join(base,rel)).split(/\r?\n/);
  let delta=0;
  for(const item of (grouped.get(file)??[]).sort((a,b)=>a.line-b.line)){
    const at=item.line+delta;
    if(!lines[at]?.includes('// PK | '+item.mode+' | '))throw Error('Source drift '+item.symbol);
    item.line=at;roots.push(item);
    item.evidence=evidenceRoot+'/'+item.evidence;
    lines[at]=lines[at].replace(' | _analysis/',()=> ' | '+evidenceRoot+'/_analysis/');
    if(item.mode==='reviewed'){
      const review=reviews[item.symbol];
      item.refs=[...new Set([...item.refs,...refs(review.body)])];
      continue;
    }
    if(lines[at+2]!=='#if 0')throw Error('Missing analysis view '+item.symbol);
    const split=lines.indexOf('#else',at+3),end=lines.indexOf('#endif',split+1);
    if(split<at||end<split)throw Error('Invalid view '+item.symbol);
    let body=lines.slice(at+3,split);
    const p=item.patch;
    if(p)body=['    // Manual pseudocode | '+p.note,...p.body.split('\n').map(s=>s?'    '+s:'')];
    else if(item.mode==='UE wrapper only')body=['    // Wrapper only. Native body unknown.',...body.map(s=>'    // '+s.trimEnd())];
    else body=[lines[at+1].replace(' Original UHT stub remains active.',''),...body];
    item.refs=[...new Set([...item.refs,...refs(body.join('\n'))])];
    lines.splice(at+1,end-at,...body);
    delta+=body.length-(end-at);
  }
  outputs.set(file,lines.join('\n'));
}
if(roots.length!==[...grouped.values()].flat().length)throw Error('Missing source files');
for(const r of roots)for(const t of r.refs)link(r,t);

let c,handle,jmap,misses=0,peak=0;
async function recover(va){
  const dest=path.join(cache,va+'.json');
  if(fs.existsSync(dest)){
    const d=json(dest);
    if(d.entry!==va)throw Error('Wrong cache entry '+va);
    return d;
  }
  if(!c){
    c=client(path.join(cache,'.session'));await c.init();
    handle=(await c.call('image_open',{path:path.resolve(exe)})).handle;
    jmap=(await c.call('ue_import',{handle,path:path.resolve(map)})).handle;
  }
  if(misses++%32===0)peak=Math.max(peak,(await c.call('stats')).workingSet);
  let last;
  for(const limit of [512,160]){
    let slice;
    try{
      slice=await c.call('decompile_function',{handle,jmap,va,limit,readable:true,timeout_ms:4000});
      const d=slice.result;
      if(!d.code||d.entry!==va)throw Error('Invalid result '+va);
      const entry={entry:va,code:d.code,complete:d.complete,exits:d.exits,lineVa:d.lineVa};
      save(dest,JSON.stringify(entry));
      return entry;
    }catch(e){last=e.message}
    finally{if(slice)await c.call('unload',{handle:slice.handle})}
  }
  return {error:last};
}
try{
  for(const n of queue){
    if(n.level>depth)break;
    const d=await recover(n.target);
    n.error=d.error;n.complete=d.complete;
    if(!d.code)continue;
    const patch=native[n.target],name='sub_'+n.target.slice(2);
    if(patch&&(!patch.note||!patch.body?.trim()||!patch.signature?.includes(name+'(')))
      throw Error('Invalid native review '+name);
    n.signature=patch?.signature??'unknown '+name+'(...)';
    n.code=patch?patch.body.split('\n').map(s=>'  '+s).join('\n'):d.code.trimEnd();
    n.refs=[...new Set([...refs(d.code),...refs(n.code)])].filter(t=>t!==n.target);
    for(const t of n.refs)link(n,t);
  }
}finally{if(c)await c.close()}

for(const va of [...Object.keys(native),...Object.keys(aliases)])if(!nodes.get(va)?.code)throw Error('Unused native review '+va);
const groups=new Map();
for(const n of queue){
  if(!n.code)continue;
  const owners=new Set();
  // Propagate ownership down shortest paths only. Recursion cannot change the owner.
  for(const parent of n.parents){
    if(!parent.level)owners.add(parent.file);
    else if(parent.level<n.level)for(const f of parent.owners)owners.add(f);
  }
  n.owners=owners;
  const modules=new Set([...owners].map(f=>f.split('/')[0]));
  const first=modules.size===1?[...modules][0]:'';
  const module=first&&!first.includes('.')?first:'SharedNative';
  const unit=owners.size===1?path.parse([...owners][0]).name:'Shared_'+n.target.slice(2,6);
  const file=module+'/Private/Native/'+unit+'.native.cpp';
  if(!groups.has(file))groups.set(file,[]);
  groups.get(file).push(n);n.file=file;
}
function includes(file,items){
  const headers=new Set();
  for(const item of items)for(const t of item.refs){
    const def=nodes.get(t)?.file;
    if(def&&def!==file)headers.add(path.posix.relative(path.posix.dirname(file),def.replace(/\.cpp$/,'.h')));
  }
  return [...headers].sort().map(h=>'#include "'+h+'"');
}
for(const [file,items] of grouped){
  if(!file.endsWith('.cpp'))continue;
  const deps=includes(file,items);
  if(!deps.length)continue;
  const header=path.posix.join(path.posix.dirname(file),'Native',path.posix.parse(file).name+'.deps.native.h');
  if(outputs.has(header))throw Error('Dependency header collision '+header);
  outputs.set(header,['#pragma once',...deps.map(s=>s.replace(/^#include "Native\//,'#include "').replace(/^#include "\.\.\//,'#include "../../')),''].join('\n'));
  const lines=outputs.get(file).split('\n');
  const at=lines[0].startsWith('#include')?1:0;
  lines.splice(at,0,'#include "Native/'+path.posix.basename(header)+'"');
  outputs.set(file,lines.join('\n'));
  for(const r of items)if(r.line>=at)r.line++;
}
for(const [file,list] of groups){
  if(outputs.has(file))throw Error('Collision '+file);
  const header=file.replace(/\.cpp$/,'.h');
  if(outputs.has(header))throw Error('Header collision '+header);
  outputs.set(header,['#pragma once','// unknown denotes unrecovered ABI',...list.map(n=>n.signature+';'),''].join('\n'));
  const lines=['// Psychokinesis | native pseudocode | ownership inferred from direct UHT callers',
    '#include "'+path.basename(header)+'"',...includes(file,list),''];
  for(const n of list.sort((a,b)=>Number(!!native[b.target])-Number(!!native[a.target])||a.target.localeCompare(b.target))){
    const parents=[...n.parents].map(p=>p.symbol??p.target);
    lines.push('// '+n.target+' | '+(n.complete?'complete CFG':'partial CFG')+' | callers: '+parents.slice(0,4).join(', ')+(parents.length>4?' ...':''));
    const alias=aliases[n.target];
    if(alias)lines.push('// sub_'+n.target.slice(2)+(native[n.target]?.note===alias.note?'':' | '+alias.note));
    if(native[n.target])lines.push('// Manual pseudocode | '+native[n.target].note);
    n.line=lines.length+1;
    lines.push(n.signature+' {',...n.code.split('\n'),'}','');
    delete n.code;
  }
  outputs.set(file,lines.join('\n'));
}
const manifest=path.join(out,'files.json');
const old=fs.existsSync(manifest)?json(manifest):[];
for(const f of old)if(!outputs.has(f)&&f.includes('/Private/Native/')&&/\.native\.(cpp|h)$/.test(f))fs.rmSync(path.join(source,safe(f)),{force:true});
for(const [f,original] of outputs){
  const text=rewriteNativeIds(original,va=>aliases[va]?.name);
  const dest=path.join(source,f);
  if(!fs.existsSync(dest)||fs.readFileSync(dest,'utf8')!==text)save(dest,text);
}
save(manifest,JSON.stringify([...outputs.keys()]));
const workspace=path.join(out,'Recovered.code-workspace');
if(!fs.existsSync(workspace))save(workspace,JSON.stringify({
  folders:[{path:'Source'}],
  settings:{'files.associations':{'*.h':'cpp'},'C_Cpp.errorSquiggles':'disabled'}
},null,2));
function tsv(name,header,items){
  save(path.join(out,name+'.tsv'),[header,...items].map(row=>row.map(s=>String(s??'').replace(/[\t\r\n]/g,' ')).join('\t')).join('\n')+'\n');
}
tsv('names',['address','original','name','file','line','evidence'],Object.entries(aliases).map(([va,a])=>
  [va,'sub_'+va.slice(2),a.name,nodes.get(va).file,nodes.get(va).line,a.note]));
tsv('functions',['symbol','target','file','line','view','evidence'],roots.map(r=>[r.symbol,r.target,r.file,r.line,r.patch?'manual':r.mode,r.evidence]));
tsv('review-queue',['symbol','target','chars','noise','complete','file','line'],tasks.sort((a,b)=>b.size-a.size).map(r=>[r.symbol,r.target,r.size,r.noise,r.complete,r.file,r.line]));
tsv('helpers',['target','level','file','line','status','callers','error'],queue.map(n=>[n.target,n.level,n.file,n.line,n.error?'failed':n.file?n.complete?'complete':'partial':'depth-limit',n.parents.size,n.error]));
tsv('calls',['caller','callerVA','callee','file','line'],queue.flatMap(n=>[...n.parents].map(p=>[p.symbol??p.target,p.target,n.target,n.file,n.line])));
const stats={depth,named:identifiers.size,roots:roots.length,manual:used.size,nativeManual:Object.keys(native).length,reviewed:roots.filter(r=>r.mode==='reviewed').length,
  queued:tasks.length,units:groups.size,direct:queue.filter(n=>n.level===1).length,
  directWritten:queue.filter(n=>n.level===1&&n.file).length,written:queue.filter(n=>n.file).length,
  partial:queue.filter(n=>n.file&&!n.complete).length,failed:queue.filter(n=>n.error).length,
  frontier:queue.filter(n=>n.level>depth).length,misses,peak,ms:performance.now()-start};
save(path.join(out,'project.json'),JSON.stringify(stats,null,2));
console.log(stats);
if(stats.failed)process.exitCode=1;
