import {client,fixture} from './client.mjs';
import fs from 'node:fs';
import os from 'node:os';
import {join,resolve} from 'node:path';
import assert from 'node:assert/strict';

const dir=fs.mkdtempSync(join(os.tmpdir(),'pk-decompile-'));
const path=fixture(dir), map=join(dir,'test.jmap');
const pe=fs.readFileSync(path);
const samples=[
 '85c08b41047501c3c3', // test eax, eax; mov eax,[rcx+4]; jne ...
 '31c00f57c0660fefc9660fefcac3', // three zero idioms and one vector XOR
 '488b0501000000c3', // RIP + 1 from next instruction
 '85c00f95c2480f45cac3', // setnz, cmovnz
 'ffc975fcc3', // do { ecx--; } while(ecx != 0)
 'eb0230d0c3', // skip an unreachable XOR
 'ffe0', // unknown target
 'f30f1001f30f10c8f30f110ac3', // memory SSE load clears upper lanes
 '39d17e01c3c3', // signed comparison
 '4889c8483bca480f45c2c3', // compare / conditional move
 'e8fbffffffc3', // recursive call is not a CFG successor
 '488b011b01c3', // scalar fallback
 'e81b000000e816000000ffd0c3', // same callee twice, then indirect
 'c3',
 '300411880411c3', // indexed read-modify-write and pure store
 '803c11007501c3c3', // folded comparison reads through an index
 'eb1e', // unconditional jump to a different runtime entry
 '90ebfd', // back to the start of this same runtime function
 '75dec3', // conditional transfer to an earlier runtime entry
 'ebbf' // jump into the middle of a runtime function
];
samples.forEach((hex,i)=>pe.write(hex,0x400+32*i,'hex'));
// The exception directory contains two sorted RUNTIME_FUNCTION records.
pe.writeUInt32LE(0x3000,152+112+3*8);
pe.writeUInt32LE(24,152+116+3*8);
[0x1400,0x1402,0x3040,0x1420,0x1423,0x3040].forEach((v,i)=>pe.writeUInt32LE(v,0x2200+4*i));
fs.writeFileSync(path,pe);
const names=['VertexOrphaned','BooleanXOR','Xor_Int','XORByte','Base64Encode','ReceiveAdd'];
fs.writeFileSync(map,JSON.stringify({objects:Object.fromEntries(names.map(n=>[n,{type:'Class'}]))}));
const c=client(join(dir,'db')),call=c.call;
try{
 await c.init();
 const {handle}=await call('image_open',{path});
 const jmap=(await call('ue_import',{handle,path:map})).handle;
 const search=async(query,token=true)=>(await call('ue_search',{handle:jmap,query,token})).items;
 assert.deepEqual(await search('xor'),names.slice(1,4));
 assert.equal((await search('xor',false)).length,4);
 assert.deepEqual(await search('Base64'),['Base64Encode']);
 assert.deepEqual(await search('codec'),[]);
 const view=async p=>{
   const d=await call('decompile_function',{handle,...p});
   const {code,lineVa}=d.result;
   assert.equal(code?code.split('\n').length:0,lineVa.length);
   for(const [,l] of code.matchAll(/goto (L_[a-f0-9]+)/g))assert.ok(code.includes(l+':'));
   await call('unload',{handle:d.handle});
   return d.result;
 };
 const sample=(i,opts={})=>view({va:'0x'+(0x140001200+i*32).toString(16),...opts});
 const main=await view({});
 assert.equal(main.features.diamonds,1);
 assert.match(main.code,/if \(u32\[rcx\] != 0x0\)/);
 assert.match(main.code,/else \{/);
 assert.equal(main.instructions,6);
 const capture=(await sample(0)).code;
 assert.match(capture,/bool pred_\w+ = eax != 0;\s+eax = u32\[rcx \+ 0x4\];\s+if \(pred_/);
 const zeros=(await sample(1)).features;
 assert.deepEqual([zeros.zero,zeros.xor,zeros.vectorXor],[3,0,1]);
 assert.match((await sample(2)).code,/u64\[0x140001248\]/);
 assert.match((await sample(3)).code,/flags = test\(eax, eax\);\s+dl = condition_JNZ\(flags\)/);
 assert.match((await sample(4)).code,/while \(ecx != 0\)/);
 assert.equal((await sample(5)).features.xor,0);
 assert.equal((await sample(6)).exits[0].reason,'unresolved transfer');
 assert.match((await sample(7)).code,/xmm0 = zext128\(u32\[rcx\]\);\s+low32\(xmm1\) = low32\(xmm0\);/);
 assert.match((await sample(8)).code,/signed\(ecx\) <= signed\(edx\)/);
 assert.match((await sample(9)).code,/rax = select\(rcx != rdx, rdx, rax\)/);
 assert.equal((await sample(10)).instructions,2);
 assert.equal((await sample(11)).features.fallback,1);
 assert.equal((await view({limit:1})).exits[0].reason,'budget');
 assert.equal((await view({length:1})).exits[0].reason,'partial');
 assert.equal((await call('summary',{handle})).lifts,0);
 const caller=await sample(12,{calls:true});
 assert.equal(caller.instructions,4);
 assert.deepEqual(caller.calls,{direct:[{target:'0x1400013a0',sites:['0x140001380','0x140001385']}],indirect:['0x14000138a'],tailCandidates:[]});
 assert.equal((await view({va:caller.calls.direct[0].target})).instructions,1);
 assert.equal((await sample(14)).features.indexedReads,1);
 assert.equal((await sample(15)).features.indexedReads,1);
 const tail=await sample(16,{calls:true});
 assert.equal(tail.runtimeEnd,'0x140001402');
 assert.equal(tail.instructions,1);
 assert.equal(tail.complete,false);
 assert.equal(tail.exits[0].reason,'outside');
 assert.deepEqual(tail.calls.tailCandidates,[{target:'0x140001420',sites:['0x140001400']}]);
 assert.deepEqual((await view({va:'0x140001421',calls:true})).calls.tailCandidates,[]);
 for(const i of [18,19])assert.deepEqual((await sample(i,{calls:true})).calls.tailCandidates,[]);
 const im=await call('image_open',{path:resolve('.local/transform.exe')});
 const d=await call('decompile_function',{handle:im.handle});
 const {features,code,complete}=d.result;
 console.log(code,features);
 assert.ok(complete);
 assert.equal(features.loops,1);
 assert.equal(features.xor,1);
 assert.equal(features.byteXor,1);
 assert.ok(features.zero>0 && features.indexedReads>=1 && features.shifts>=1);
 assert.match(code,/while \(unsigned\(/);
 assert.match(code,/u8\[.+\] = /);
 assert.equal((await call('summary',{handle:im.handle})).lifts,0);
 // Independent differential check against the LowUIR interpreter. The
 // alphabet and mask are synthetic. No target process or network is used.
 const data=[0,4,61,255,170,12],mask=23;
 const table=Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/');
 const bytes=(address,array)=>Array.from(array,(x,i)=>({address:String(address+i),size:1,value:String(x)}));
 for(const count of [0,data.length]){
   const f=await call('frame_create',{handle:im.handle,args:['0x400000',String(count),'0x400100',String(mask)],
     regions:[{address:'0x400000',size:512}],inputs:[...bytes(0x400000,data),...bytes(0x400100,table)]});
   const run=await call('run',{handle:f.handle,timeout_ms:2000});
   assert.equal(run.stop,'Returned');
   for(const [i,x] of data.entries()){
     const result=await call('memory_read',{handle:f.handle,address:String(0x400000+i),size:1});
     assert.equal(Number(result.value),i<count?(table[x>>2]^mask):x);
   }
   await call('unload',{handle:f.handle});
 }
 const archive=await call('save',{handle:d.handle});
 await call('unload',{handle:d.handle});
 const restored=await call('restore',{handle:im.handle,id:archive.id});
 assert.deepEqual(restored.result,d.result);
 await call('archive_delete',archive);
 console.log('PASS function, conditions, typed memory, SSE, XOR, term search, budgets and persistence');
}finally{
 await c.close();
 fs.unlinkSync(path);fs.unlinkSync(map);
 if(fs.existsSync(join(dir,'db')))fs.rmdirSync(join(dir,'db'));
 fs.rmdirSync(dir);
}
