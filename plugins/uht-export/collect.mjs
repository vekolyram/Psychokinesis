import {client} from '../client.mjs';
import {scan} from './scan.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
const [exe,map,root,out]=process.argv.slice(2);
if(!out)throw Error('collect.mjs PE JMAP UHT EMPTY_OUTPUT');
if(!out || !root)throw Error('Supply UHT root and a separate output directory');
for(const [a,b] of [[root,out],[out,root]]){
  const rel=path.relative(a,b);
  if(!path.isAbsolute(rel) && rel!=='..' && !rel.startsWith('..'+path.sep))
    throw Error('Keep source and output trees disjoint');
}
const {methods,decls}=scan(root);
const targets=new Set(methods.map(m=>m.type));
for(const [type,list] of decls)if(!targets.has(type))methods.push({...list[0],status:'header-only'});
fs.mkdirSync(out);
const raw=path.join(out,'_analysis');
fs.mkdirSync(raw);
async function digest(file){
  const hash=createHash('sha256');
  for await(const chunk of fs.createReadStream(file))hash.update(chunk);
  return hash.digest('hex');
}
const meta={exe:await digest(exe),jmap:await digest(map)};
const c=client(path.join(raw,'.session')),call=c.call;
const save=(name,data)=>fs.writeFileSync(path.join(raw,name+'.json'),JSON.stringify(data,null,2));
try{
  await c.init();
  const {handle}=await call('image_open',{path:path.resolve(exe)});
  const jmap=(await call('ue_import',{handle,path:path.resolve(map)})).handle;
  save('coverage',await call('ue_coverage',{handle:jmap}));
  async function slice(name,args){
    const d=await call(name,{handle,...args});
    await call('unload',{handle:d.handle});
    return d.result;
  }
  const dec=(va,args={})=>slice('decompile_function',{va,jmap,calls:true,limit:512,timeout_ms:4000,...args});
  const freq=new Map(),cache=new Map();
  for(const [id,m] of methods.entries()){
    m.id=id;
    if(m.status && m.status!=='header-only')continue;
    try{
      const info=await call('ue_type',{handle:jmap,type:m.type});
      m.wrapper=info.functionVa;
      if(!m.wrapper){m.status??='unbound';m.reason=info.boundary??'no VA';continue}
      if(!cache.has(m.wrapper)){
        const d=await dec(m.wrapper);
        save(m.wrapper,d);
        cache.set(m.wrapper,{calls:d.calls,complete:d.complete});
        for(const x of d.calls.direct)freq.set(x.target,(freq.get(x.target)||0)+1);
      }
      const {calls,complete}=cache.get(m.wrapper);
      m.complete=complete;
      m.direct=calls.direct;
      m.status??='wrapper';
    }catch(e){m.status??='unbound';m.reason=e.message}
  }
  save('bindings',{...meta,methods});
  console.log('bound',cache.size);
  for(const m of methods){
    if(m.status!=='wrapper' || !m.complete || m.name.endsWith('_Implementation'))continue;
    try{
      // A single uncommon direct edge after the FFrame::Code update.
      // Never promote this heuristic to a confirmed native binding.
      const ir=await slice('hir',{va:m.wrapper,instructions:256,limit:256});
      if(!ir.complete || ir.rows.next!=null)continue;
      const rows=ir.rows.items;
      const edges=[];
      for(const r of rows){
        if(r.op!=='CALL' || !r.target || freq.get(r.target)>3)continue;
        const before=rows.filter(x=>x.block===r.block && x.va && BigInt(x.va)<BigInt(r.va));
        if(before.some(x=>x.op==='MOV' && x.operands[0]?.kind==='Memory' &&
          x.operands[0].register!=='RSP' && x.operands[0].displacement===32 && x.operands[0].bits===64))
          edges.push(r);
      }
      if(edges.length!==1)continue;
      const {target,va}=edges[0];
      const body=await dec(target,{wrapper:m.wrapper,ue_method:m.type,readable:true});
      save('candidate-'+m.id,body);
      m.candidate=target;m.site=va;m.nativeComplete=body.complete;
    }catch(e){m.note=e.message}
  }
  save('bindings',{...meta,methods});
  console.log('candidates',methods.filter(m=>m.candidate).length);
}finally{await c.close()}
