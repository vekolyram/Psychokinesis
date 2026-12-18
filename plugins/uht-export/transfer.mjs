import fs from 'node:fs';
import path from 'node:path';
import {client} from '../client.mjs';
import {scan} from './scan.mjs';
import {createHash} from 'node:crypto';
const [exe,map,root,out]=process.argv.slice(2);
const raw=path.join(out,'_analysis');
const read=k=>JSON.parse(fs.readFileSync(path.join(raw,k+'.json'),'utf8'));
const meta=read('bindings'),review=read('review'),{files}=scan(root);
for(const [f,digest] of [[exe,meta.exe],[map,meta.jmap]]){
  const h=createHash('sha256');
  for await(const part of fs.createReadStream(f))h.update(part);
  if(h.digest('hex')!==digest)throw Error('Image mismatch');
}
const c=client(path.join(raw,'.session')),call=c.call;
const transfers={};
try{
  await c.init();
  const {handle}=await call('image_open',{path:path.resolve(exe)});
  const jmap=(await call('ue_import',{handle,path:path.resolve(map)})).handle;
  async function instructions(va){
    const rows=[];
    let cursor=0;
    do{
      const d=await call('hir',{handle,va,instructions:256,limit:256,cursor});
      await call('unload',{handle:d.handle});
      if(!d.result.complete)return [];
      rows.push(...d.result.rows.items.filter(x=>x.va));
      cursor=d.result.rows.next;
    }while(cursor!=null);
    const index=new Map(rows.map((x,k)=>[x.va,k]));
    return rows.map(x=>({op:x.op,width:x.width,prefixes:x.prefixes,barrier:x.barrier,
      target:x.op==='CALL'?x.target:index.get(x.target)??x.target,
      next:x.next?.map(n=>index.get(n)??n),
      args:x.operands.map(a=>[a.kind,a.register,a.bits,a.index,a.scale,a.address??a.rawHex])}));
  }
  const sig=m=>files.get(m.file).split('\n')[m.line-1].replace('::'+m.name+'(','::(');
  const matchable=meta.methods.filter(m=>m.nativeComplete&&!m.abiWarning&&m.candidate);
  for(const m of matchable){
    const seed=review[m.type];
    if(!seed||seed.target!==m.candidate)continue;
    const peers=matchable.filter(n=>!review[n.type]&&n.owner===m.owner&&n.file===m.file&&sig(n)===sig(m));
    const d=read(seed.evidence??'candidate-'+m.id);
    if(!peers.length||d.instructions>256)continue;
    const type=m.type.split(':')[0];
    for(const n of peers){
      const other=read('candidate-'+n.id);
      if(other.instructions!==d.instructions||other.blocks!==d.blocks)continue;
      const a=await instructions(m.candidate),b=await instructions(n.candidate);
      if(a.length!==d.instructions||a.length!==b.length)continue;
      const diff=a.map((x,k)=>JSON.stringify(x)===JSON.stringify(b[k])?-1:k).filter(k=>k>=0);
      if(diff.length!==1)continue;
      const k=diff[0],x=a[k],y=b[k];
      if(x.op!=='ADD'||x.args[0][1]!=='RCX'||x.args[1][0]!=='Constant'||y.args[1]?.[0]!=='Constant'||
        a.slice(0,k).some(z=>z.op==='CALL'||z.args[0]?.[0]==='Register'&&['RCX','ECX','CL','CX'].includes(z.args[0][1])))continue;
      const ox=Number(x.args[1][5]),oy=Number(y.args[1][5]);
      x.args[1][5]=y.args[1][5];
      if(JSON.stringify(x)!==JSON.stringify(y))continue;
      const fields=(await call('ue_layout',{handle:jmap,type,limit:256})).fields.items;
      const at=o=>fields.filter(f=>f.offset===o&&f.inBounds&&!f.mask);
      if(at(ox).length!==1||at(oy).length!==1)continue;
      const [from]=at(ox),[to]=at(oy);
      if(from.type!==to.type||from.size!==to.size||!from.path.match(/^\w+$/)||!to.path.match(/^\w+$/))continue;
      const pattern=new RegExp('\\b'+from.path+'\\b','g');
      if(!pattern.test(seed.body))continue;
      transfers[n.type]={source:m.type,target:n.candidate,from:from.path,to:to.path,type:to.type,
        instruction:k,count:a.length,body:seed.body.replace(pattern,to.path)};
    }
  }
  fs.writeFileSync(path.join(raw,'transfers.json'),JSON.stringify(transfers,null,2));
  console.log(Object.keys(transfers));
}finally{await c.close()}
