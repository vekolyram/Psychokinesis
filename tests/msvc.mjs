import {client} from './client.mjs';
import fs from 'node:fs';
import {join,resolve} from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
const root=fs.mkdtempSync(join(os.tmpdir(),'pk-msvc-'));
const c=client(root);
const call=c.call;
const sample=join(root,'layout.jmap');
const type='/Script/Test.Example';
const base='/Script/Test.Base';
const field=(name,offset,size,mask)=>({name,offset,size,array_dim:1,type:mask?'BoolProperty':'IntProperty',field_mask:mask});
fs.writeFileSync(sample,JSON.stringify({objects:{
 [base]:{type:'Class',properties:[field('mode',0,4),field('score',4,4)]},
 [type]:{type:'Class',super_struct:base,properties:[field('flag',88,1,1),field('flag2',88,1,2),
  {...field('array',8,4),array_dim:20}]},
 '/Script/Other.Example':{type:'Class',properties:[]},
 [type+':Test']:{type:'Function',func:'0x140001000'}
}}));
try{
 await c.init();
 const path=resolve('.local/scenario.exe');
 const im=await call('image_open',{path}),handle=im.handle;
 const cfg=await call('cfg',{handle,length:128});
 assert.equal(cfg.result.blocks.length,4);
 assert.equal(cfg.result.blocks[0].successors.length,2);
 assert.equal(cfg.result.exits.length,0);
 console.log('MSVC CFG',cfg.result.blocks.map(b=>b.label));
 const jmap=(await call('ue_import',{handle,path:sample})).handle;
 assert.equal((await call('ue_type',{handle:jmap,type:type+':Test'})).functionVa,null);
 assert.equal((await call('ue_fields',{handle:jmap,type,offset:'88'})).items.length,2);
 assert.equal((await call('ue_fields',{handle:jmap,type,offset:'87'})).items[0].name,'array');
 const object='0x400000',score='0x400004',bits='0x400058';
 const f=(await call('frame_create',{handle,args:[object,'3'],regions:[{address:object,size:128}],
   inputs:[{address:object,value:'0'},{address:score,value:'10'},{address:bits,size:1,value:'0'}]})).handle;
 const snap=(await call('snapshot_create',{handle:f})).handle;
 const fork=async()=> (await call('snapshot_fork',{handle:snap})).handle;
 let last;
 for(const mode of [1,0]){
   for(const named of [false,true]){
    const frame=await fork();
    await call('memory_patch',{handle:frame,address:object,value:String(mode)});
    const watch=async(field,address,size,mask)=>call('watch_write',{handle:frame,...(named?
     {jmap,type,field,object}:{address,size,mask})});
    await watch('score',score,4,'0');
    await watch('flag',bits,1,'1');
    const run=()=>call('run',{handle:frame,timeout_ms:1000});
    const resume=event=>call('resume',{handle:frame,event});
    const a=await run();
    assert.equal(a.pending.value.value,mode?'0x7':'0xd');
    await resume(a.eventId);
    const b=await run();
    assert.equal(b.pending.old.value,'0x2');
    assert.equal(b.pending.value.value,'0x3');
    if(named){
     assert.deepEqual(last,[a.va,b.va]);
     assert.equal(a.pending.field,base+'.score');
     assert.equal(b.pending.field,type+'.flag');
    }
    last=[a.va,b.va];
    await resume(b.eventId);
    assert.equal((await run()).stop,'Returned');
    await call('unload',{handle:frame});
   }
 }
 console.log('PASS MSVC replay, inherited fields, bit watch and numeric parity',last);
}finally{await c.close();fs.unlinkSync(sample);fs.rmdirSync(root);}
