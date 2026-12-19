import fs from 'node:fs'
import path from 'node:path'
import {name,render,expr} from './kismet.mjs'
const [root,map,project]=process.argv.slice(2)
if(!map)throw Error('index.mjs extracted-directory map.jmap [v4-project]')
const out=(file,s)=>{let dest=path.join(root,file);fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,s)}
const tab=(...a)=>a.map(x=>String(x??'').replace(/[\t\r\n]/g,' ')).join('\t')+'\n'
const sink=(file,...fields)=>{const fd=fs.openSync(path.join(root,file),'w');let buf=tab(...fields)
 function flush(){fs.writeFileSync(fd,buf);buf=''}
 return (...a)=>{if(!a.length){flush();fs.closeSync(fd);return}buf+=tab(...a);if(buf.length>262144)flush()}}
const native=new Map(),counts={packages:0,functions:0,partial:0,cdo:0,statements:0,opaque:0,edges:0},kinds={}
function reflection(){
 const j=JSON.parse(fs.readFileSync(map,'utf8')),base=BigInt(j.image_base_address)
 for(let [id,obj] of Object.entries(j.objects)){
  if(obj.type!=='Function')continue
  let addr=obj.func?BigInt(obj.func):0n
  const delta=addr-base
  native.set(id,{wrapper:obj.function_flags?.includes('FUNC_Native')&&delta>=0n&&delta<0x100000000n?'0x'+(0x140000000n+delta).toString(16):'',flags:obj.function_flags})
 }
}
reflection()
if(project)for(let line of fs.readFileSync(path.join(project,'functions.tsv'),'utf8').trimEnd().split(/\r?\n/).slice(1)){
 let [id,va,,,view]=line.split('\t'),n=native.get(id)
 if(n&&va!==n.wrapper&&['manual','native candidate','reviewed'].includes(view))n.body=va
}
const files=fs.readFileSync(path.join(root,'packages.tsv'),'utf8').trimEnd().split(/\r?\n/).filter(s=>s.endsWith('\tblueprint')).map(s=>s.split('\t')[0]).sort()
const forward=sink('calls.tsv','caller','offset','callee','kind','entry','wrapper','nativeBody')
const reverse=sink('callers.tsv','callee','caller','offset','kind','entry','wrapper','nativeBody')
const functions=sink('functions.tsv','function','statements','complete','file','line')
const cdos=sink('defaults.tsv','class','parent','properties','cardName','file')
const graph=sink('native.tsv','symbol','wrapper','nativeBody','flags')
for(let [id,n] of native)graph(id,n.wrapper,n.body,n.flags)
graph()
const ref=o=>{if(!o?.ObjectPath)return ''
 let p=o.ObjectPath.replace(/\.\d+$/,'')
 return p+'.'+name(o)}
function edge(from,at,to,kind,entry=''){
 if(!to)return
 const n=native.get(to)
 forward(from,at,to,kind,entry,n?.wrapper,n?.body)
 reverse(to,from,at,kind,entry,n?.wrapper,n?.body)
 counts.edges++;kinds[kind]=(kinds[kind]??0)+1
}
const owner=x=>ref(x?.Variable?.Property?.PropertyClass)||ref(x?.Variable?.Property?.MetaClass)||ref(x?.Value)?.replace('Default__','')
const prop=x=>x?.Variable?.Property?.Name??x?.Variable?.Path?.[0]
function analyze(fn,cls){
 const from=cls+':'+fn.Name,bindings=new Map()
 if(fn.SuperStruct?.ObjectPath)edge(ref(fn.SuperStruct),'',from,'override')
 let at
 function visit(x,receiver=cls){
  if(!x||typeof x!=='object')return
  if(Array.isArray(x)){for(let e of x)visit(e);return}
  if(!x.Token){for(let e of Object.values(x))visit(e);return}
  if(x.ContextExpression){
   visit(x.ObjectExpression)
   visit(x.ContextExpression,owner(x.ObjectExpression)||(x.ObjectExpression?.Token==='EX_Self'?cls:'?'))
   return
  }
  if(x.Function&&x.Parameters){
   let to=typeof x.Function==='string'?receiver+':'+x.Function:ref(x.Function)
   let entry=to.includes(':ExecuteUbergraph_')?x.Parameters[0]?.Value:''
   edge(from,at,to,native.get(to)?.wrapper?'native':native.has(to)?'reflected':typeof x.Function==='string'?'virtual':'direct',entry)
   for(let a of x.Parameters){
    let callback=prop(a)&&bindings.get(prop(a))
    if(callback&&native.has(to))edge(to,at,callback,'callback-candidate',from)
   }
  }
  if(x.Token==='EX_BindDelegate'){
   const handler=(x.ObjectTerm?.Token==='EX_Self'?cls:owner(x.ObjectTerm)||'?')+':'+name(x.FunctionName)
   if(prop(x.Delegate))bindings.set(prop(x.Delegate),handler)
   edge(from,at,handler,'bind')
  }
  if(x.Token==='EX_AddMulticastDelegate'){
   const d=x.MulticastDelegate?.ContextExpression??x.MulticastDelegate,handler=bindings.get(prop(x.Delegate))
   if(handler&&prop(d))edge((ref(d.Variable?.Owner)||cls)+'#'+prop(d),at,handler,'subscriber-candidate',from)
  }
  if(x.Token==='EX_CallMulticastDelegate'&&prop(x.Delegate))
    edge(from,at,(ref(x.Delegate.Variable?.Owner)||cls)+'#'+prop(x.Delegate),'broadcast')
  for(let [k,v] of Object.entries(x))if(!['Variable','Property','Function','Value','RValuePointer'].includes(k)||v?.Token)visit(v)
 }
 for(let x of fn.ScriptBytecode??[]){at=x.StatementIndex;visit(x)}
}
for(let file of files){
 let objects=JSON.parse(fs.readFileSync(path.join(root,'raw',file+'.json'),'utf8'))
 let base=file.replace(/\.(uasset|umap)$/i,''),source='Source/'+file+'.cpp'
 let code=['// Kismet pseudocode | '+file+' | L = script bytecode offset']
 counts.packages++
 for(let o of objects){
  if(o.Name.startsWith('Default__')){
   let cls=o.Name.slice(9),bp=objects.find(x=>x.Name===cls),parent=ref(bp?.SuperStruct)
   let dest='CDO/'+file+'.'+encodeURIComponent(cls)+'.json'
   out(dest,JSON.stringify({class:base+'.'+cls,parent,serialized:o.Properties??{}},null,2))
   cdos(base+'.'+cls,parent,Object.keys(o.Properties??{}).length,o.Properties?.Name,dest);counts.cdo++
  }
  if(o.Type!=='Function')continue
  let cls=ref(o.Outer)||base,body=o.ScriptBytecode??[],complete=body.at(-1)?.Token==='EX_EndOfScript'
  analyze(o,cls)
  let text=render(o)
  code.push('', '// '+cls+':'+o.Name+(complete?'':' | partial or no script'))
  functions(cls+':'+o.Name,body.length,complete,source,code.length+1)
  code.push(...text.split('\n'))
  counts.functions++;counts.statements+=body.length;counts.partial+=+!complete;counts.opaque+=(text.match(/opaque\(/g)??[]).length
 }
 out(source,code.join('\n')+'\n')
}
for(let f of [functions,cdos,forward,reverse])f()
out('stats.json',JSON.stringify({...counts,kinds},null,2))
console.log(counts,kinds)
