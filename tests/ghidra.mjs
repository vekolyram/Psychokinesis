import {client,fixture} from './client.mjs';
import fs from 'node:fs';
import os from 'node:os';
import {join,resolve} from 'node:path';
import assert from 'node:assert/strict';

const [path,map]=process.argv.slice(2);
const dir=fs.mkdtempSync(join(os.tmpdir(),'pk-ghidra-'));
const pe=fixture(dir);
const bytes=fs.readFileSync(pe);
bytes.write('8bc2c3',0x400,'hex'); // return edx
bytes.write('e9fb050000',0x500,'hex'); // skip 1531 bytes which must not be copied
bytes.write('8bc2c3',0xb00,'hex');
fs.writeFileSync(pe,bytes);
const c=client(join(dir,'db')),call=c.call;
const open=async path=>(await call('image_open',{path})).handle;
const worker=handle=>call('ghidra_open',{handle});
const drop=handle=>call('unload',{handle});
const view=(handle,options={})=>call('ghidra_decompile',{handle,...options});
const summary=handle=>call('summary',{handle});
try{
 await c.init();
 const image=await open(pe);
 const w=await worker(image);
 assert.equal(w.handle,(await worker(image)).handle);
 assert.equal(w.starts,1);
 assert.equal((await call('image_close',{handle:image})).closed,false);
 await assert.rejects(view(image),/Expected GhidraWorker/);
 await assert.rejects(view(w.handle,{limit:1}),/Incomplete CFG/);
 assert.equal((await summary(w.handle)).requests,0);
 const a=await view(w.handle);
 assert.match(a.result.code,/if \(/);
 assert.equal(a.result.copiedBytes,13);
 const b=await view(w.handle,{va:'0x140001200'});
 assert.notEqual(a.result.code,b.result.code);
 assert.match(b.result.code,/return param_2;/);
 const sparse=await view(w.handle,{va:'0x140001300'});
 assert.equal(sparse.result.copiedBytes,8);
 assert.equal(sparse.result.mappedBytes,1539);
 const again=await view(w.handle);
 assert.deepEqual(a.result,again.result);
 assert.equal((await summary(w.handle)).starts,1);
 const saved=await call('save',{handle:a.handle});
 for(const x of [a,b,sparse,again,w])await drop(x.handle);
 await assert.rejects(summary(w.handle),/Unknown handle/);
 const r=await call('restore',{handle:image,id:saved.id});
 assert.deepEqual(r.result,a.result);
 await drop(r.handle);
 await call('archive_delete',saved);
 assert.equal((await call('image_close',{handle:image})).closed,true);

 const im=await open(resolve('.local/transform.exe'));
 const ctx=await worker(im);
 const samples=[];
 let code,firstBytes;
 for(let i=0;i<21;i++){
   const t=performance.now();
   const d=await view(ctx.handle);
   samples.push(performance.now()-t);
   if(!i){code=d.result.code;firstBytes=(await summary(ctx.handle)).privateBytes;}
   assert.equal(code,d.result.code);
   await drop(d.handle);
 }
 assert.match(code,/while \(/);
 assert.match(code,/\^/);
 assert.match(code,/uint8_t/);
 assert.match(code,/>> 2/);
 const stats=await summary(ctx.handle);
 assert.equal(stats.starts,1);
 assert.equal(stats.requests,21);
 assert.equal((await summary(im)).lifts,0);
 await assert.rejects(view(ctx.handle,{signature:['void','void']}),/Unsupported signature/);
 await assert.rejects(view(ctx.handle,{signature:['u32;invalid']}),/Unsupported signature/);
 const typed=await view(ctx.handle,{signature:['u32','u8*','u32','u8*','u8']});
 assert.equal(typed.result.signatureSource,'caller');
 assert.match(typed.result.code,/^uint32_t pk_signature/);
 assert.match(typed.result.code,/arg1\[.+\] = arg4 \^ arg3\[/);
 assert.match(typed.result.code,/return \w+;/);
 const untyped=await view(ctx.handle);
 assert.equal(untyped.result.code,code);
 assert.equal(untyped.result.signatureSource,'inferred');
 await drop(typed.handle);
 await drop(untyped.handle);
 console.log(JSON.stringify({firstMs:samples[0],warmMedianMs:samples.slice(1).sort((a,b)=>a-b)[10],
   firstBytes,privateBytes:stats.privateBytes,starts:stats.starts,requests:stats.requests,code,typedCode:typed.result.code}));
 await drop(ctx.handle);
 assert.equal((await call('image_close',{handle:im})).closed,true);

 if(path&&map){
   const real=await open(path);
   const jmap=(await call('ue_import',{handle:real,path:map})).handle;
   const g=await worker(real);
   const before=await summary(real);
   let copied=0;
   for(const field of ['Row','Column','RowSpan','ColumnSpan','Layer']){
     const type='/Script/UMG.GridSlot:Set'+field;
     const {functionVa:va}=await call('ue_type',{handle:jmap,type});
     assert.ok(va);
     const d=await view(g.handle,{va,jmap});
     assert.ok(d.result.symbols.includes(type));
     assert.ok(d.result.code.includes('{'));
     copied+=d.result.copiedBytes;
     await drop(d.handle);
   }
   const after=await summary(real);
   const info=await summary(g.handle);
   assert.equal(info.starts,1);
   assert.equal(info.requests,5);
   assert.equal(after.lifts,0);
   assert.equal(after.opens,before.opens);
   console.log(JSON.stringify({functions:info.requests,starts:info.starts,copied,readBytes:after.readBytes-before.readBytes,lifts:after.lifts}));
   await drop(g.handle);
   await drop(jmap);
   assert.equal((await call('image_close',{handle:real})).closed,true);
 }
 console.log('PASS Ghidra slices, reuse, sparse remap, archive, explicit unload');
}finally{
 await c.close();
 fs.unlinkSync(pe);
 if(fs.existsSync(join(dir,'db')))fs.rmdirSync(join(dir,'db'));
 fs.rmdirSync(dir);
}
