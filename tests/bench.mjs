import {client,fixture} from './client.mjs';
import {join} from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import assert from 'node:assert/strict';
const root=fs.mkdtempSync(join(os.tmpdir(),'pk-bench-')),path=fixture(root);
const times=async(n,f)=>{
 const data=[];
 for(let i=0;i<n;i++){
  const start=performance.now();
  await f(i);
  data.push(performance.now()-start);
 }
 const sorted=data.slice().sort((a,b)=>a-b);
 return {first:+data[0].toFixed(3),p50:+sorted[Math.floor(n*.5)].toFixed(3),p95:+sorted[Math.floor(n*.95)].toFixed(3)};
};
for(const faster of [false,true]){
 let c=client(root,faster);
 try{
  await c.init();
  let {handle}=await c.call('image_open',{path});
  const frame=(await c.call('frame_create',{handle,va:'0x140001120'})).handle;
  const ids=[];
  for(let i=0;i<24;i++) ids.push((await c.call('save',{handle:frame})).id);
  await c.close();
  c=client(root,faster);await c.init();
  handle=(await c.call('image_open',{path})).handle;
  const restore=await times(50,async i=>{
    const s=await c.call('restore',{handle,id:ids[i%24]});
    await c.call('unload',{handle:s.handle});
  });
  const info=await times(100,i=>c.call('archive_info',{id:ids[i%24]}));
  const memory=await c.call('stats',{});
  console.log({faster,restore,info,privateMiB:memory.privateBytes/1048576});
  const xref=await times(100,async i=>{
    const x=await c.call('xref',{handle,va:'0x140001100',length:13,target:'0x140001000'});
    assert.equal(x.result.indexHit,i!==0);
    await c.call('unload',{handle:x.handle});
  });
  const meta=await c.call('summary',{handle});
  assert.equal(meta.lifts,0);
  const f=(await c.call('frame_create',{handle,va:'0x140001120'})).handle;
  const vm=await times(50,async()=>assert.equal((await c.call('run',{handle:f,max_steps:10000,timeout_ms:2000})).stop,'BudgetExhausted'));
  const replays=await times(50,async()=>{
    const d=await c.call('decompile',{handle});
    await c.call('unload',{handle:d.handle});
  });
  console.log({xref,vm,irPerSec:Math.round(10e6/vm.p50),replays,readBytes:meta.readBytes});
  for(const id of ids)await c.call('archive_delete',{id});
 }finally{await c.close();}
}
fs.unlinkSync(path);fs.rmdirSync(root);
