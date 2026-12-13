import {client} from './client.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {join} from 'node:path';

// Opt-in integration test. No generated guest code or host DLL execution.
const [path,file,dll,out]=process.argv.slice(2);
assert.ok(path&&file&&dll,'pass the actual PE, matching jmap and x64 vcruntime140.dll');
let c=client('.local/ue-dll-check');
const call=(...args)=>c.call(...args);
const hex=n=>'0x'+n.toString(16);
const release=handle=>call('unload',{handle});
const execute=handle=>call('run',{handle,max_steps:10000,timeout_ms:3500});
async function events(handle){
 const items=[];
 let cursor=0;
 do {
   const page=await call('events',{handle,cursor,limit:512});
   items.push(...page.items);
   cursor=page.next;
 }while(cursor!=null);
 return items;
}
async function result(handle){
 const words=[];
 for(let i=0;i<80;i+=8){
   const {knownValue,knownMask}=await call('memory_read',{handle,address:hex(0x301000+i),size:8});
   words.push({knownValue,knownMask});
 }
 return words;
}
async function checkRelocation(original,other){
 const b=fs.readFileSync(dll);
 const opt=b.readUInt32LE(60)+24;
 const rva=b.readUInt32LE(opt+112+5*8);
 const section=original.sections.find(s=>rva+Number(original.imageBase)>=Number(s.va)&&
   rva+Number(original.imageBase)<Number(s.va)+s.length);
 const pos=Number(section.offset)+rva+Number(original.imageBase)-Number(section.va);
 let off=pos+8;
 while((b.readUInt16LE(off)>>>12)!==10)off+=2;
 const target=b.readUInt32LE(pos)+(b.readUInt16LE(off)&4095);
 const read=async(m,delta,length)=>Buffer.from((await call('image_read',{
   handle:m.handle,va:hex(Number(m.imageBase)+target+delta),length})).hex,'hex');
 const from=(await read(original,0,8)).readBigUInt64LE();
 const to=(await read(other,0,8)).readBigUInt64LE();
 assert.equal(to-from,BigInt(other.imageBase)-BigInt(original.imageBase));
 assert.deepEqual(await read(other,2,4),(await read(other,0,8)).subarray(2,6));
 return {rva:hex(target),from:hex(from),to:hex(to)};
}
try{
 await c.init();
 const {handle}=await call('image_open',{path});
 const jmap=(await call('ue_import',{handle,path:file})).handle;
 const type='/Script/kards.FunctionLibrary:GetAllStaticCards';
 const va=(await call('ue_type',{handle:jmap,type})).functionVa;
 const seed=await call('ssa',{handle,va,jmap,semantic:true});
 const via=seed.result.semantic.evidence.find(x=>x.kind==='resultTransfer').via;
 const create=modules=>call('frame_create',{handle,va,ssa:seed.handle,modules,observe:true,
   args:['0','0x300000','0x301000'],regions:[{address:'0x300000',size:8192}],
   inputs:[{address:'0x300020',size:8,value:'0'},...Array.from({length:10},(_,i)=>({
     address:hex(0x301000+i*8),size:8,value:'0'}))]});
 const original=await call('dll_map',{path:dll});
 assert.equal((await call('dll_map',{path:dll})).handle,original.handle);
 const relocated=await call('dll_map',{path:dll,base:hex(Number(original.imageBase)+0x20000000)});
 assert.ok(relocated.relocations>0);
 const pointer=await checkRelocation(original,relocated);
 await assert.rejects(call('dll_map',{path}),/Expected DLL/);
 await assert.rejects(create([original.handle,relocated.handle]),/Duplicate DLL/);
 const overlap=await call('dll_map',{path:dll,base:(await call('summary',{handle})).imageBase});
 await assert.rejects(create([overlap.handle]),/ModuleOverlap/);
 await release(overlap.handle);
 const plain=await create([]);
 const modeled=await execute(plain.handle);
 assert.equal(modeled.stop,'Returned');
 const baseline=await result(plain.handle);
 const observed=(await events(plain.handle)).find(e=>e.call?.model==='memmove');
 const summary=await call('function_summary',{handle:plain.handle,va:observed.call.site});
 assert.equal(summary.provider,'crt');
 const report={entry:va,pointer,summary,baselineSteps:modeled.steps,baselineInstructions:modeled.instructions,runs:[]};
 let code,dllCode,archive;
 for(const m of [original,relocated]){
   const modules=[m.handle];
   const exp=await call('dll_export',{handle:m.handle,symbol:'memmove'});
   assert.ok(exp.executable);
   assert.equal((await call('dll_export',{handle:m.handle,symbol:'#'+exp.ordinal})).va,exp.va);
   // The empty map's inline storage can legitimately contain unknown bits.
   // Also copy known nonzero metadata through the same real EXE thunk.
   const src=hex(BigInt(seed.result.semantic.source)+0x28n);
   const reference=Buffer.from((await call('image_read',{handle,va:src,length:16})).hex,'hex');
   assert.ok(reference.some(b=>b!==0));
   const known=await call('frame_create',{handle,va:summary.entry,modules,args:['0x301000',src,'16'],
     regions:[{address:'0x301000',size:4096}]});
   assert.equal((await execute(known.handle)).stop,'Returned');
   const copied=Buffer.alloc(16);
   for(let i=0;i<16;i++){
     const byte=await call('memory_read',{handle:known.handle,address:hex(0x301000+i),size:1});
     assert.equal(byte.knownMask,'0xff');
     copied[i]=Number(byte.value);
   }
   assert.deepEqual(copied,reference);
   assert.ok((await events(known.handle)).some(e=>e.module?.target===exp.va));
   await release(known.handle);
   const f=await create(modules);
   const binding=await call('function_summary',{handle:f.handle,va:observed.call.site});
   assert.equal(binding.provider,'dll');
   assert.equal(binding.guestTarget,exp.va);
   const slot=h=>call('memory_read',{handle:h,address:summary.slot,size:8});
   assert.equal((await slot(f.handle)).value,exp.va);
   assert.notEqual((await slot(plain.handle)).value,exp.va);
   assert.equal((await release(m.handle)).closed,false);
   await call('watch_write',{handle:f.handle,address:observed.call.destination,size:8});
   const hit=await execute(f.handle);
   assert.equal(hit.stop,'WatchpointHit');
   assert.equal(hit.activeDll,exp.module);
   assert.equal(hit.activeSummary,null);
   const snapshot=await call('snapshot_create',{handle:f.handle});
   await release(f.handle);
   assert.equal((await release(m.handle)).closed,false);
   let frozen=snapshot.handle;
   if(m===relocated){
     archive=(await call('save',{handle:frozen})).id;
     await release(frozen);
     await assert.rejects(call('restore',{handle,id:archive}),/ModuleMismatch/);
     await assert.rejects(call('restore',{handle,id:archive,modules:[original.handle]}),/ModuleMismatch/);
     frozen=(await call('restore',{handle,id:archive,modules})).handle;
   }
   const fork=await call('snapshot_fork',{handle:frozen});
   await release(frozen);
   await call('resume',{handle:fork.handle,event:fork.eventId});
   await call('watch_clear',{handle:fork.handle});
   const run=await execute(fork.handle);
   assert.equal(run.stop,'Returned');
   assert.equal(run.truncated,false);
   const log=await events(fork.handle);
   const transitions=log.filter(x=>x.kind==='module');
   assert.equal(transitions[0].address,exp.va);
   const thunk=await call('decompile_function',{handle,va:transitions[0].va,trace:fork.handle,observed_only:true});
   const jump=thunk.result.optimization.transfers.find(x=>x.site===transitions[0].va);
   assert.equal(jump.target,exp.va);
   assert.ok(jump.slot);
   await release(thunk.handle);
   assert.equal(transitions[0].module.symbol,'memmove');
   const site=await call('disassemble',{handle,va:observed.call.site,limit:1});
   assert.equal(transitions[1].address,hex(Number(observed.call.site)+site.result.rows[0].length));
   await release(site.handle);
   assert.ok(!log.some(x=>x.kind==='summary'));
   assert.deepEqual(await result(fork.handle),baseline);
   const notes=await call('decompile_function',{handle,va:via,trace:fork.handle,limit:320});
   assert.ok(notes.result.code.includes('call memmove('));
   const annotated=await call('ssa',{handle,va:via,trace:fork.handle,limit:512});
   assert.equal(annotated.result.rows.items.find(x=>x.va===observed.call.site).module.target,exp.va);
   await release(annotated.handle);
   const body=await call('decompile_function',{handle:m.handle,va:exp.va,trace:fork.handle,limit:320});
   assert.ok(body.result.trace.sites.length);
   code=notes.result.code;
   dllCode=body.result.code;
   report.runs.push({base:m.imageBase,relocations:m.relocations,space:f.space,binding,exp,
     knownCopy:{src,expected:reference.toString('hex'),actual:copied.toString('hex')},
     breakpoint:hit.pending,stop:run.stop,steps:run.steps,instructions:run.instructions,
     transitions,writes:log.filter(x=>x.kind==='write' && Number(x.va)>=Number(m.imageBase)&&
       Number(x.va)<Number(m.imageBase)+f.space.modules[0].size),result:baseline});
   for(const h of [notes.handle,body.handle,fork.handle])await release(h);
 }
 assert.equal((await call('function_summary',{handle:plain.handle,va:observed.call.site})).provider,'crt');
 for(const h of [plain.handle,seed.handle,jmap,original.handle,relocated.handle])
   assert.equal((await release(h)).closed,true);
 assert.equal((await call('image_close',{handle})).closed,true);
 await c.close();
 c=client('.local/ue-dll-check');
 await c.init();
 const reopened=await call('image_open',{path});
 const remapped=await call('dll_map',{path:dll,base:relocated.imageBase});
 const restored=await call('restore',{handle:reopened.handle,id:archive,modules:[remapped.handle]});
 const replay=await call('snapshot_fork',{handle:restored.handle});
 await call('resume',{handle:replay.handle,event:replay.eventId});
 await call('watch_clear',{handle:replay.handle});
 const final=await execute(replay.handle);
 assert.equal(final.stop,'Returned');
 assert.deepEqual(await result(replay.handle),baseline);
 report.crossProcess={activeDll:replay.activeDll,stop:final.stop,instructions:final.instructions,matched:true};
 await call('archive_delete',{id:archive});
 if(out){
   fs.mkdirSync(out,{recursive:true});
   fs.writeFileSync(join(out,'dll-run.json'),JSON.stringify(report,null,2));
   fs.writeFileSync(join(out,'caller.vm.txt'),code);
   fs.writeFileSync(join(out,'memmove.vm.txt'),dllCode);
 }
 console.log('PASS real DLL, isolation, rebasing, IAT, exports, breakpoints, archive and return buffer',pointer);
}finally{await c.close()}
