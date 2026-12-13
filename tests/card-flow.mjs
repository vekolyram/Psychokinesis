import {client} from './client.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {join} from 'node:path';

// Opt-in: supply the actual local build and its matching reflection dump.
// The regression uses relationships between methods, not a table of VAs.
const [path,file,out]=process.argv.slice(2);
assert.ok(path && file,'pass PE and matching jmap paths');
const c=client('.local/ue-card-check'), call=c.call;
const output={};
function save(name,data){
 if(out)output[name]=typeof data==='string'?data:JSON.stringify(data,null,2);
}
try{
 await c.init();
 const {handle}=await call('image_open',{path});
 const jmap=(await call('ue_import',{handle,path:file})).handle;
 const ue=(name,args)=>call(name,{handle:jmap,...args});
 const layout=async(type,extra={})=>{
   const args={type,limit:256,...extra};
   const result=await ue('ue_layout',args);
   while(result.fields.next!=null){
     const cursor=result.fields.next;
     assert.equal(cursor,result.fields.items.length);
     const page=await ue('ue_layout',{...args,cursor});
     assert.ok(page.fields.items.length);
     result.fields.items.push(...page.fields.items);
     result.fields.next=page.fields.next;
   }
   return result;
 };
 const method=async type=>{
   const m=await ue('ue_type',{type});
   assert.equal(m.boundary,'runtime-entry',type);
   assert.ok(m.functionVa);
   assert.ok((await ue('ue_functions',{va:m.functionVa})).candidates.items.includes(type));
   return m.functionVa;
 };
 const slice=async(name,p)=>{
   const d=await call(name,{handle,jmap,...p});
   await call('unload',{handle:d.handle});
   return d.result;
 };
 const flow=(va,depth=1,extra={})=>slice('function_flow',{va,depth,max_functions:32,limit:512,instructions:320,...extra});
 const detail=(f,fn,kind)=>f.events.items.filter(x=>x.fn===fn&&x.detail?.kind===kind).map(x=>x.detail);
 const fn='/Script/kards.FunctionLibrary:',get=fn+'GetAllStaticCards';
 const entry=await method(get);
 const reflection=await layout(get);
 const value=reflection.fields.items.find(x=>x.role==='return');
 assert.equal(value.type,'TMap<FName, /Script/kards.BaseCardObject*>');
 assert.equal(value.size,80);
 const root=await flow(entry,2);
 assert.equal(root.events.next,null);
 assert.equal(root.capped,false);
 const first=detail(root,entry,'call').find(x=>x.registers.rcx?.startsWith('sp@')&&x.rax===x.registers.rcx);
 assert.ok(first);
 const native=first.target;
 const copyCall=detail(root,native,'call').find(x=>x.registers.rcx===first.rax&&x.rax===first.rax);
 assert.ok(copyCall);
 const source=copyCall.registers.rdx;
 assert.ok(detail(root,native,'static').some(x=>x.address===source&&x.section==='.data'));
 assert.ok(detail(root,entry,'call').some(x=>x.registers.rcx==='arg2'&&x.registers.rdx===first.rax));
 const copy=copyCall.target;
 const body=await slice('decompile_function',{va:copy,limit:320});
 assert.equal(body.complete,true);
 assert.ok(body.instructions>30);
 const short=await flow(entry,0,{limit:1});
 assert.equal(short.events.next,1);
 assert.equal(short.contexts,1);
 const bounded=await flow(entry,2,{max_functions:1});
 assert.ok(bounded.capped);
 const base='/Script/kards.BaseCardObject',owner='/Script/kards.KardsGameInstance2';
 const addon=owner+':AddStaticCard',add=await method(addon);
 const par=(await layout(addon)).fields.items.find(x=>x.path==='card');
 assert.equal(par.type,base+'*');
 const addGraph=await flow(add,1,{arg_types:[owner]});
 const writer=addGraph.events.items.find(r=>r.detail?.kind==='static'&&r.detail.address===source);
 assert.ok(writer);
 const arg_types=[owner,base];
 const typed=await flow(writer.fn,0,{arg_types});
 const field=detail(typed,writer.fn,'field').find(x=>x.field.name==='Name');
 assert.equal(field.field.type,'FName');
 assert.equal(field.field.offset,80);
 const annotated=await slice('decompile_function',{va:writer.fn,arg_types});
 assert.ok(annotated.code.includes('BaseCardObject.Name (FName)'));
 const raw=await slice('decompile_function',{va:writer.fn});
 assert.ok(!raw.code.includes('BaseCardObject.Name'));
 await assert.rejects(flow(entry,0,{arg_types:['/Script/Unknown.Missing']}),/arg_types/);
 const library=await layout('/Script/kards.CardLibrary',{depth:2});
 const stats=library.fields.items.find(x=>x.path==='LibraryStats.StatCardsOwned');
 assert.ok(stats?.inBounds);
 const filtered=await layout(library.type,{offset:String(stats.offset)});
 assert.ok(filtered.fields.items.some(x=>x.path===stats.path));
 assert.equal(library.fields.items.find(x=>x.path==='allStaticCardsByTitle').type,'TMap<FString, FName>');
 const other={};
 for(const name of ['GetStaticCardNames','GetStaticCard','StaticCardExists']){
   const va=await method(fn+name);
   const graph=await flow(va);
   const ref=graph.events.items.find(x=>x.detail?.kind==='static'&&x.detail.address===source);
   assert.ok(ref,name);
   other[name]={entry:va,reference:ref};
 }
 const subsystem='/Script/KardsSubsystems.CollectionSubsystem';
 const texts=subsystem+':GetCardTexts',textEntry=await method(texts);
 const textGraph=await flow(textEntry,1,{arg_types:[subsystem]});
 const lookup=textGraph.events.items.find(x=>x.detail?.kind==='offset'&&x.detail.owner===subsystem&&x.detail.offset===64);
 assert.ok(lookup);
 const subCall=detail(textGraph,textEntry,'call').find(x=>x.target===lookup.fn);
 assert.equal(subCall.registers.rcx,'arg0');
 assert.ok(subCall.registers.rdx?.startsWith('sp@'));
 assert.equal(subCall.rax,subCall.registers.rdx);
 const subsystemLayout=await layout(subsystem);
 assert.ok(subsystemLayout.chain.includes('/Script/Engine.GameInstanceSubsystem'));
 const report={entry,native,copy,source,first,copyCall,other,
   add:{entry:add,native:writer.fn,argumentTypeSource:'Manual Win64 native binding using the reflected instance method and card parameter',arg_types,field},
   text:{entry:textEntry,native:lookup.fn,subCall,lookup},
   note:'Static evidence only. The text lookup is a separate comparison. No link from GetAllStaticCards to this subsystem is assumed.'};
 save('evidence.json',report);
 save('flow.json',root);
 save('add-flow.json',addGraph);
 save('texts-flow.json',textGraph);
 const layouts={reflection,library,baseCard:await layout(base),subsystemLayout,
   cardName:await layout(base,{offset:'80'}),add:await layout(addon),getTexts:await layout(texts)};
 save('ue-layouts.json',layouts);
 save('ue-layouts.txt',Object.values(layouts).map(r=>[
   r.chain.join(' <- '),r.kind+'   size '+r.size+' bytes',
   ...r.fields.items.map(f=>'  +0x'+f.offset.toString(16).padStart(4,'0')+
     '   '+f.type+' '+f.path+(f.count>1?'['+f.count+']':'')+
     (f.mask?' mask=0x'+f.mask.toString(16):'')+(f.role?' ('+f.role+')':'')+'   ['+f.owner+']')
 ].join('\n')).join('\n\n'));
 save('AddStaticCard.annotated.txt',annotated.code);
 save('GetAllStaticCards.light.txt',(await slice('decompile_function',{va:entry})).code);
 if(out){
   const g=await call('ghidra_open',{handle});
   for(const [name,va] of Object.entries({GetAllStaticCards_wrapper:entry,GetAllStaticCards_native:native,
           Map_copy:copy,AddStaticCard_native:writer.fn,GetCardTexts_wrapper:textEntry,GetCardTexts_native:lookup.fn})){
     const d=await slice('ghidra_decompile',{handle:g.handle,va,limit:400});
     assert.equal(d.signatureSource,'inferred');
     save(name+'.c',d.code);
     save(name+'.json',d);
   }
   await call('unload',{handle:g.handle});
   fs.mkdirSync(out,{recursive:true});
   for(const [name,data] of Object.entries(output)) fs.writeFileSync(join(out,name),data);
 }
 assert.equal((await call('summary',{handle})).lifts,0);
 await call('unload',{handle:jmap});
 assert.equal((await call('image_close',{handle})).closed,true);
 console.log('PASS catalog flow, UE layout, fields, aliases, limits and subsystem',entry,native,copy,source,lookup.fn);
}finally{await c.close()}
