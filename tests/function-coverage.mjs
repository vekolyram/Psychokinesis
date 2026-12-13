// Optional corpus check. Only MCP reads the PE and reflection dump.
// No executable bytes, function addresses or object paths in the report.
import {client} from './client.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import {join} from 'node:path';
const [path,map]=process.argv.slice(2);
assert.ok(path && map,'pass image and jmap paths');
const dir=fs.mkdtempSync(join(os.tmpdir(),'pk-functions-'));
const c=client(dir),call=c.call;
try{
 await c.init();
 const {handle}=await call('image_open',{path});
 const j=await call('ue_import',{handle,path:map});
 const coverage=await call('ue_coverage',{handle:j.handle});
 const seen=new Set();
 const report={checked:0,complete:0,instructions:0,withFeature:{},withExit:{},retry:{attempts:0,completed:0,outputLimit:0},
   final:{complete:0,withExit:{},withTailCandidates:0,tailSites:0}};
 const count=(obj,k)=>obj[k]=(obj[k]??0)+1;
 const view=async(va,limit)=>{
   const d=await call('decompile_function',{handle,va,limit,calls:true,timeout_ms:3000});
   await call('unload',{handle:d.handle});
   const r=d.result;
   assert.equal(r.lineVa.length,r.code?r.code.split('\n').length:0);
   for(const [,label] of r.code.matchAll(/goto (L_[0-9a-f]+)/g)) assert.ok(r.code.includes(label+':'));
   return r;
 };
 const start=performance.now();
 let cursor=0;
 do{
   const page=await call('ue_search',{handle:j.handle,query:'',cursor,limit:512});
   for(const type of page.items){
     if(!type.includes(':'))continue;
     const {functionVa:va}=await call('ue_type',{handle:j.handle,type});
     if(!va||seen.has(va))continue;
     seen.add(va);
     const r=await view(va,200);
     report.checked++;
     report.instructions+=r.instructions;
     if(r.complete)report.complete++;
     for(const [k,v] of Object.entries(r.features))if(v)count(report.withFeature,k);
     const gaps=new Set(r.exits.map(e=>e.reason));
     for(const reason of gaps)count(report.withExit,reason);
     let last=r;
     if(gaps.has('budget')){
       report.retry.attempts++;
       try{
         last=await view(va,512);
         if(last.complete)report.retry.completed++;
       }catch(e){
         if(!e.message.includes('exceeds output budget'))throw e;
         report.retry.outputLimit++;
       }
     }
     if(last.complete)report.final.complete++;
     for(const reason of new Set(last.exits.map(e=>e.reason)))count(report.final.withExit,reason);
     const tails=last.calls.tailCandidates;
     if(tails.length){
       report.final.withTailCandidates++;
       assert.ok(!last.complete);
       for(const t of tails){
         assert.ok(last.exits.some(e=>e.va===t.target&&e.reason==='outside'));
         report.final.tailSites+=t.sites.length;
       }
     }
   }
   cursor=page.next;
 }while(cursor!=null);
 report.ms=Math.round(performance.now()-start);
 report.lifts=(await call('summary',{handle})).lifts;
 assert.equal(report.checked,coverage.runtimeEntries);
 assert.equal(report.lifts,0);
 console.log(JSON.stringify(report,null,2));
}finally{
 await c.close();
 fs.rmdirSync(dir);
}
