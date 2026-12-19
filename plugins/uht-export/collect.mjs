import {client} from '../client.mjs';
import {scan} from './scan.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
const started=performance.now();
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
  const inline_global=process.env.PK_INLINE_GLOBAL==='1';
  if(inline_global && process.env.PK_NATIVE_NAMES){
    const names=JSON.parse(fs.readFileSync(process.env.PK_NATIVE_NAMES,'utf8'));
    // Mark protected VAs without losing the sub_ identifiers used for project edges.
    for(const va of Object.keys(names))await call('symbol_edit',{handle,va,name:'sub_'+va.slice(2)});
  }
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
  const bound=performance.now();
  const previous=process.argv[6];
  const review=previous?JSON.parse(fs.readFileSync(path.join(previous,'_analysis','review.json'),'utf8')):{};
  const views=previous && fs.existsSync(path.join(previous,'_analysis','views.json'))?
    JSON.parse(fs.readFileSync(path.join(previous,'_analysis','views.json'),'utf8')):{};
  const aliases=new Map();
  for(const [type,r] of Object.entries(review)){
    const m=methods.find(x=>x.type===type);
    if(!m || r.exe!==meta.exe || r.jmap!==meta.jmap || r.wrapper!==m.wrapper ||
        !m.direct?.some(x=>x.target===r.target))throw Error('Review mismatch '+type);
    const name=m.owner+'_'+m.name;
    if(aliases.has(r.target)&&aliases.get(r.target)!==name)throw Error('Ambiguous review '+name);
    aliases.set(r.target,name);
    await call('symbol_edit',{handle,va:r.target,name});
  }
  save('review',review);save('views',views);
  let peak=0;
  for(const m of methods){
    if(m.status!=='wrapper' || !m.complete || m.name.endsWith('_Implementation'))continue;
    const patch=review[m.type],view=views[m.type];
    const args={handle,jmap,ue_method:m.type};
    if(m.id%32===0)peak=Math.max(peak,(await call('stats')).workingSet);
    try{
      if(view){
        if(!/^[\w-]+$/.test(view))throw Error('Invalid view');
        const d=await dec(m.wrapper,{semantic:true,depth:3});
        if(!d.semantic?.code)throw Error('Semantic projection unavailable');
        save(view,d);continue;
      }
      const flow=await call('ue_unwrap',{...args,va:m.wrapper});
      if(!flow.complete && !patch)continue;
      let edges=flow.edges.filter(x=>freq.get(x.targetVa)<=3);
      if(!flow.isStatic)edges=edges.filter(x=>x.receiver);
      const edge=patch?flow.edges.find(x=>x.targetVa===patch.target):edges.length===1?edges[0]:null;
      if(!edge && !patch)continue;
      const target=patch?.target??edge.targetVa;
      let d;
      try{d=await dec(target,{ast:true,wrapper:m.wrapper,ue_method:m.type,readable:true,inline_global})}
      catch(e){
        if(!/hidden return buffer|Unsupported native ABI|output budget|no direct call/i.test(e.message))throw e;
        m.abiWarning=e.message;
        d=await dec(target,{ast:true,readable:true,limit:512});
      }
      const evidence=patch?.evidence??'candidate-'+m.id;
      if(!/^[\w-]+$/.test(evidence))throw Error('Invalid evidence');
      try{d.lower=await call('ue_lower',{...args,va:target,wrapper:m.wrapper})}
      catch(e){m.lowerError=e.message}
      d.binding=edge;save(evidence,d);
      m.candidate=target;m.site=edge?.site;m.crossBlock=edge?.crossBlock;m.nativeComplete=d.complete;
    }catch(e){if(patch||view)throw e;m.note=e.message}
  }
  save('bindings',{...meta,methods});
  const stats=await call('stats');
  save('perf',{collectMs:performance.now()-started,boundMs:bound-started,peakSampledWorkingSet:Math.max(peak,stats.workingSet),stats});
  console.log('candidates',methods.filter(m=>m.candidate).length);
}finally{await c.close()}
