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
 const addGraph=await flow(add);
 const writer=addGraph.events.items.find(r=>r.detail?.kind==='static'&&r.detail.address===source);
 assert.ok(writer);
 const writerTypes=addGraph.events.items.find(x=>x.kind==='function'&&x.fn===writer.fn).registerTypes;
 assert.equal(writerTypes.rcx,owner+'*');
 assert.equal(writerTypes.rdx,par.type);
 assert.ok(detail(addGraph,writer.fn,'field').some(x=>x.field.name==='Name'&&x.field.type==='FName'));
 const arg_types=[writerTypes.rcx,writerTypes.rdx].map(t=>t.slice(0,-1));
 const addWrapper=await slice('decompile_function',{va:add,semantic:true});
 assert.ok(addWrapper.semantic.evidence.some(x=>x.kind==='objectArgument'&&x.name==='card'));
 assert.ok(addWrapper.code.includes('BaseCardObject* card'));
 save('AddStaticCard.wrapper.txt',addWrapper.code);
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
   add:{entry:add,native:writer.fn,argumentTypeSource:addGraph.hints.evidence,arg_types,field},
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
 const projected=await slice('decompile_function',{va:entry,semantic:true});
 const {semantic}=projected;
 assert.equal(semantic.container,'TMap');
 assert.equal(semantic.source,source);
 assert.ok(semantic.code.includes('FunctionLibrary::GetAllStaticCards()'));
 assert.equal(semantic.evidence.find(e=>e.kind==='containerCopy').target,copy);
 assert.equal((await slice('decompile_function',{va:entry,depth:0,semantic:true})).semantic.code,null);
 const types=va=>root.events.items.find(x=>x.fn===va&&x.kind==='function').registerTypes;
 assert.equal(types(entry).r8,value.type+'*');
 assert.equal(types(native).rcx,types(entry).r8);
 assert.equal(types(copy).rdx,types(copy).rcx);
 assert.equal(types(copy).rdx,types(entry).r8);
 save('GetAllStaticCards.ue.cpp',semantic.code);
 save('GetAllStaticCards.semantic.json',projected);
 const asset='/Script/kards.KardsAssetManager',preload=await method(asset+':PreloadCardData');
 const pre=await flow(preload,1,{instructions:400});
 const array=pre.events.items.find(x=>x.detail?.field?.name==='AssetsAlreadyLoaded.Num');
 assert.ok(array);
 const ownerType=pre.events.items.find(x=>x.kind==='function'&&x.fn===array.fn).registerTypes.rcx;
 assert.equal(ownerType,asset+'*');
 const preBody=await slice('decompile_function',{va:array.fn,arg_types:[ownerType.slice(0,-1)],limit:400});
 for(const part of ['Data','Num','Max'])assert.ok(preBody.code.includes('AssetsAlreadyLoaded.'+part));
 save('PreloadCardData.flow.json',pre);
 save('PreloadCardData.annotated.txt',preBody.code);
 const initial=await call('image_read',{handle,va:source,length:value.size});
 assert.equal(initial.partial,false);
 assert.equal(Buffer.from(initial.hex,'hex').readUInt32LE(8),0);
 save('table-image.json',initial);
 assert.equal((await call('summary',{handle})).lifts,0);
 // Register the candidate only after verifying the anonymous leaf view.
 const ue_method='/Script/kards.MatchControllerV2:GetCurrentActionID';
 const wrapperVa=await method(ue_method);
 const anonymous=await slice('decompile_function',{va:wrapperVa,inline_small:true});
 const getter=anonymous.optimization.summaries.find(s=>s.kind==='getter'&&s.inlined);
 assert.ok(getter);
 assert.equal(getter.budget,20);
 const rarityWrapper=await method(fn+'GetMaxCountByRarity');
 const rarityBody=await slice('decompile_function',{va:rarityWrapper,calls:true,limit:256});
 const rarityVa=rarityBody.calls.direct.at(-1).target;
 const seedFrame=await call('frame_create',{handle,va:rarityVa,args:['0','0x301000'],observe:true,regions:[{address:'0x301000',size:4096}]});
 const search=await call('vm_explore',{handle:seedFrame.handle,index:0,limit:12});
 assert.ok(search.samples.every(x=>x.stop==='Returned'));
 const summaryPaths=await call('vm_paths',{handle,traces:search.traces});
 assert.equal(summaryPaths.distinctFlows,4);
 assert.deepEqual(new Set(summaryPaths.samples.map(s=>s.outputs[0].value)),new Set(['0x0','0x1','0x2','0x3','0x4']));
 const joint=await slice('decompile_function',{va:rarityVa,wrapper:rarityWrapper,traces:search.traces,observed_only:true});
 assert.ok(joint.code.includes('ERarityEnum::Unique'));
 assert.equal((await call('summary',{handle:seedFrame.handle})).steps,0);
 for(const h of [...search.traces,seedFrame.handle])await call('unload',{handle:h});
 console.log('PASS automatic paths, retained outcomes, seed isolation',search.samples.length,search.traces.length);
 const tight=await slice('decompile_function',{va:wrapperVa,inline_small:true,inline_cost:1});
 assert.ok(tight.optimization.summaries.some(s=>s.cost>1&&!s.inlined));
 assert.ok(anonymous.code.includes(getter.expression));
 const named=await slice('decompile_function',{va:getter.target,wrapper:wrapperVa,ue_method});
 assert.ok(named.code.includes('::GetCurrentActionID('));
 const retained=await slice('decompile_function',{va:wrapperVa,inline_small:true});
 assert.ok(retained.code.includes('::GetCurrentActionID('));
 assert.ok(!retained.optimization.summaries.some(s=>s.target===getter.target));
 const slots=(await ue('ue_vslot',{type:'/Script/kards.KardsAssetManager',index:97})).slots;
 assert.equal(slots[1].owner,'/Script/Engine.AssetManager');
 assert.equal(slots[0].target,slots[1].target);
 assert.equal(BigInt(slots[0].cell)-BigInt(slots[0].table),97n*8n);
 const moveWrapper=await method('/Script/kards.BaseCardObject:CanMoveAndAttackInTheSameTurn');
 const moveVa=(await slice('decompile_function',{va:moveWrapper,calls:true})).calls.direct.at(-1).target;
 const expanded=await slice('decompile_function',{va:moveVa,wrapper:moveWrapper,inline_delegate:true,calls:true});
 assert.equal(expanded.expanded.length,1);
 assert.equal(expanded.code.split('\n').length,expanded.lineVa.length);
 assert.ok(expanded.code.includes('inline_frame'));
 const shared=expanded.calls.direct.find(x=>x.sites.includes(expanded.expanded[0]));
 const incoming=await call('trace_up',{handle,va:shared.target,depth:1,limit:5});
 assert.ok(new Set(incoming.rows.map(x=>x.caller)).size>1);
 const conservative=await slice('decompile_function',{va:moveVa,wrapper:moveWrapper,inline_global:true});
 assert.ok(!conservative.expanded.includes(expanded.expanded[0]));
 const wrapped=await method('/Script/kards.FunctionLibrary:GetWrappedTextLines');
 const wrappedVa=(await slice('decompile_function',{va:wrapped,calls:true})).calls.direct.filter(x=>x.sites.length===1).at(-1).target;
 const trial=inline_cost=>slice('decompile_function',{va:wrappedVa,wrapper:wrapped,inline_global:true,inline_cost,ast:true});
 const accepted=await trial(undefined);
 const edge=accepted.inlineTrials.find(x=>x.accepted);
 assert.ok(edge && edge.uniqueDirectSites===1 && edge.cost>1 && edge.cost<=edge.budget);
 assert.ok(accepted.expanded.includes(edge.site) && accepted.code.includes('inline_frame'));
 assert.ok(accepted.ast.body.some(s=>s.kind==='InlineFrame' && s.data.function.entry===edge.target));
 const plain=await slice('decompile_function',{va:wrappedVa,wrapper:wrapped,inline_global:true,inline_cost:edge.cost});
 assert.ok(plain.inlineTrials.some(x=>x.site===edge.site && x.cost===edge.cost && x.accepted));
 assert.equal(accepted.code.split('\n').length,accepted.lineVa.length);
 const rejected=await trial(1);
 assert.ok(rejected.inlineTrials.some(x=>x.site===edge.site && x.cost>1 && !x.accepted));
 assert.ok(!rejected.expanded.includes(edge.site));
 await call('symbol_edit',{handle,va:edge.target,name:'KeepWrappedLinesHelper'});
 assert.ok(!(await trial(512)).expanded.includes(edge.site));
 await call('symbol_edit',{handle,va:edge.target,clear:true});
 console.log('PASS global inline budget',edge.site,edge.cost,edge.budget);
 const helper=await slice('decompile_function',{va:expanded.calls.direct.at(-1).target,caller:moveVa,wrapper:moveWrapper});
 assert.ok(helper.complete && helper.code.includes('self->customName1'));
 assert.ok(helper.code.includes('destroy_elements(') && helper.optimization.coalesced.length>0);
 assert.ok(helper.code.includes('release_if_nonnull('));
 const delegate=await slice('decompile_function',{va:expanded.calls.direct.find(x=>x.sites.includes(expanded.expanded[0])).target,caller:moveVa,wrapper:moveWrapper});
 for(const [fn,stride] of [[helper,16],[delegate,1]]){
   assert.equal(fn.features.induction[0].stride,stride);
   assert.ok(fn.code.includes('for (const ') && fn.features.induction[0].range);
   assert.ok(fn.optimization.rewrites.some(r=>r.kind==='temporary scope'));
   assert.ok(!fn.code.includes('cursor_'));
   const raw=await slice('decompile_function',{va:fn.entry,caller:moveVa,wrapper:moveWrapper,high_level:false});
   assert.equal(raw.instructions,fn.instructions);
   assert.ok(raw.code.includes('for (; cursor_') && !raw.optimization.fingerprints.length);
   assert.ok(!raw.code.includes('static_once('));
   const partial=await slice('decompile_function',{va:fn.entry,caller:moveVa,wrapper:moveWrapper,limit:15});
   assert.ok(!partial.complete && !partial.optimization.fingerprints.length && !partial.code.includes('static_once('));
   assert.equal(fn.lineVa.length,fn.code.split('\n').length);
   assert.ok(fn.optimization.webs.some(w=>w.livePoints>0 && w.definitions>=2));
   assert.ok(fn.optimization.objectsOnStack.some(o=>o.releases.some(r=>r.starts.length)));
   const labels=new Set([...fn.code.matchAll(/^(L_\w+):/gm)].map(m=>m[1]));
   for(const [,label] of fn.code.matchAll(/goto (L_\w+);/g))assert.ok(labels.has(label),label);
   const low=await slice('ssa',{va:fn.entry,lower:true,limit:512});
   assert.ok(low.lowered && low.complete && low.rows.items.every(r=>r.op!=='phi'));
   assert.ok(low.rows.items.some(r=>r.defs?.length));
   for(const edge of low.rows.items.filter(r=>r.op==='parallel')){
     assert.equal(new Set(edge.copies.map(c=>c.dest)).size,edge.copies.length);
     assert.ok(edge.copies.every(c=>c.dest!==c.source));
   }
 }
 assert.ok(helper.code.includes('compare_utf16_ascii_icase') && helper.code.includes('||') && !helper.code.includes('flags'));
 const cmp=helper.optimization.fingerprints.find(x=>x.name==='compare_utf16_ascii_icase');
 assert.ok(cmp.paths>=3 && cmp.results.length===10);
 assert.ok(helper.optimization.rewrites.some(x=>x.kind==='ZF join'));
 assert.ok(delegate.code.includes('static_once(') && delegate.code.includes('memcpy(') && !delegate.code.includes('GS:'));
 assert.ok(delegate.optimization.fingerprints.some(x=>x.status==='mutable image data' && !x.name));
 assert.ok(delegate.optimization.rewrites.some(x=>x.kind==='phi select'));
 assert.ok(delegate.optimization.rewrites.some(x=>x.kind==='static bytes' && x.hint==='0x03, 0x0a'));
 console.log('PASS VM fingerprint, ZF join, range loops, static initializer, RAII scope and fallback');
 assert.ok(helper.code.includes('TArray<FString>') && helper.code.includes('break;'));
 assert.ok(delegate.optimization.objectsOnStack.some(o=>o.constructors.length && o.cleanup.length));
 assert.ok(delegate.optimization.raii.some(r=>helper.optimization.raii.some(h=>h.target===r.target && h.kind==='release_storage')));
 assert.ok(delegate.code.includes('FString::init(') && delegate.code.includes('value_ecx_'));
 console.log('PASS instance slots, scoped delegate, SSA webs, induction, object lifetimes and RAII reuse');
 const ssa=(va,extra={})=>slice('ssa',{va,limit:512,...extra});
 const checkSSA=data=>{
   assert.ok(data.complete);
   assert.equal(data.rows.next,null);
   const defs=new Set(),uses=new Set();
   for(const i of data.rows.items){
     for(const d of i.defs??[i.def]){assert.ok(!defs.has(d),d);defs.add(d)}
     for(const u of i.uses??Object.values(i.incoming))uses.add(u);
   }
   for(const u of uses)assert.ok(u.endsWith('.in')||defs.has(u),u);
   assert.equal(data.rows.items.length,data.count+data.phiCount);
 };
 const wrapper=await ssa(entry,{semantic:true});
 checkSSA(wrapper);
 assert.ok(wrapper.rows.items.some(i=>i.note?.includes('TMap<')));
 save('GetAllStaticCards.ssa.json',wrapper);
 const full=await ssa(copy);
 checkSSA(full);
 assert.ok(full.rows.items.some(i=>i.def?.startsWith('MEM.phi_')));
 assert.equal((await ssa(copy,{limit:1})).rows.next,1);
 await assert.rejects(ssa(copy,{trace:jmap}),/snapshot or frame/);
 // Only provide output storage. The source is the original on-disk .data.
 const {handle:frame}=await call('frame_create',{handle,va:native,observe:true,args:['0x301000'],
   regions:[{address:'0x301000',size:4096}],
   inputs:Array.from({length:10},(_,i)=>({address:'0x'+(0x301000+i*8).toString(16),size:8,value:'0'}))});
 const run=await call('run',{handle:frame,max_steps:8000,timeout_ms:2500});
 assert.equal(run.stop,'Returned');
 assert.equal(run.truncated,false);
 const {handle:trace}=await call('snapshot_create',{handle:frame});
 await call('unload',{handle:frame});
 const committed=[];
 let traceCursor=0;
 do{
   const page=await call('itrace',{handle:trace,cursor:traceCursor,limit:17});
   assert.equal(page.full,false);
   committed.push(...page.rows.items);
   traceCursor=page.rows.next;
 }while(traceCursor!=null);
 assert.equal(committed[0].va,native);
 for(const [i,step] of committed.entries()){
   assert.equal(step.step,i);
   if(i)assert.equal(committed[i-1].nextVa,step.va);
 }
 const memoryPage=await call('itrace',{handle:trace,memory:true,limit:64});
 assert.equal(memoryPage.committed,committed.length);
 assert.ok(memoryPage.rows.items.length);
 for(const access of memoryPage.rows.items)assert.equal(committed[access.step].va,access.va);
 const pathView=await slice('decompile_function',{va:copy,trace,observed_only:true,limit:320});
 assert.equal(pathView.optimization.inherited.RDX,source);
 assert.equal(pathView.optimization.inherited.RCX,'0x301000');
 assert.ok(pathView.optimization.evaluated>0);
 assert.ok(pathView.instructions<full.count);
 assert.equal(pathView.lineVa.length,pathView.code.split('\n').length);
 const caller=await slice('decompile_function',{va:native,trace,observed_only:true});
 const copyTransfer=caller.optimization.transfers.find(t=>t.target===copy);
 assert.equal(copyTransfer.registers[1],source);
 assert.equal(copyTransfer.rax,'0x301000');
 await assert.rejects(slice('decompile_function',{va:entry,trace,observed_only:true}),/not observed/);
 assert.ok(pathView.optimization.memory.reads.some(r=>r.address && r.version.startsWith(r.slot+'.')));
 const paths=await call('vm_paths',{handle,traces:[trace]});
 assert.ok(paths.callees.some(c=>c.entry===copy&&c.aliases.includes(0)));
 assert.ok(paths.reads>0 && paths.writes>0);
 assert.ok(pathView.code.includes('VM fold:'));
 const observed=await ssa(copy,{trace});
 checkSSA(observed);
 assert.ok(observed.trace.sites.length>0);
 assert.ok(observed.count<full.count);
 const specialized=await slice('decompile_function',{va:copy,trace});
 assert.ok(specialized.code.includes('VM trace only'));
 assert.deepEqual(specialized.trace,observed.trace);
 assert.equal(specialized.instructions,observed.count);
 assert.deepEqual(await ssa(copy),full);
 await call('unload',{handle:trace});
 const alias=(await call('frame_create',{handle,va:copy,args:[source,source]})).handle;
 assert.equal((await call('run',{handle:alias,max_steps:1000})).stop,'Returned');
 const self=await ssa(copy,{trace:alias});
 checkSSA(self);
 assert.equal(self.trace.sites[0].va,observed.trace.sites[0].va);
 assert.notEqual(self.trace.sites[0].successor,observed.trace.sites[0].successor);
 await call('unload',{handle:alias});
 save('Map_copy.self.ssa.json',self);
 save('Map_copy.ssa.json',full);
 save('Map_copy.vm.ssa.json',observed);
 save('Map_copy.vm.txt',specialized.code);
 save('Map_copy.static.txt',body.code);
 save('vm-check.json',{native,source,copy,stop:run.stop,steps:run.steps,instructions:run.instructions,
   staticCount:full.count,staticPhi:full.phiCount,observedCount:observed.count,observedPhi:observed.phiCount,
   evidence:observed.trace});
 console.log('PASS UE projection, array, SSA, VM specialization',full.count,full.phiCount,'->',observed.count,observed.phiCount);
 // Carry UE result storage into the actual reflection thunk. The image is
 // unchanged. Only supply an empty FFrame and caller-owned result storage.
 const seed=await call('ssa',{handle,va:entry,jmap,semantic:true,limit:512});
 assert.equal(seed.result.inputTypes.R8,value.type+'*');
 assert.equal(seed.result.inputSizes.R8,value.size);
 assert.ok(seed.result.rows.items.some(row=>Object.values(row.types??{}).includes(value.type+'*')));
 await assert.rejects(call('frame_create',{handle,va:copy,ssa:seed.handle}),/SSA for this entry/);
 const guest=await call('frame_create',{handle,va:entry,ssa:seed.handle,args:['0','0x300000','0x301000'],
   regions:[{address:'0x300000',size:8192}],
   inputs:[{address:'0x300020',size:8,value:'0'},...Array.from({length:10},(_,i)=>({
     address:'0x'+(0x301000+i*8).toString(16),size:8,value:'0'}))]});
 await call('unload',{handle:seed.handle});
 assert.equal(guest.inputTypes.R8,value.type+'*');
 const execute=(h,max_steps=8000)=>call('run',{handle:h,max_steps,timeout_ms:2500});
 const wrapperRun=await execute(guest.handle);
 assert.equal(wrapperRun.stop,'Returned');
 const events=[];
 let cursor=0;
 do{
   const page=await call('events',{handle:guest.handle,cursor,limit:512});
   events.push(...page.items);
   cursor=page.next;
 }while(cursor!=null);
 const transfer=events.find(x=>x.call?.model==='memmove'&&x.call.owner===value.type+'*');
 assert.ok(transfer);
 assert.equal(transfer.call.provider,'crt');
 assert.equal(transfer.call.offset,16);
 assert.equal(transfer.call.bytes,16);
 const resolved=await call('function_summary',{handle,va:transfer.call.site});
 assert.equal(resolved.model,'memmove');
 assert.equal(resolved.entry,transfer.va);
 const via=semantic.evidence.find(x=>x.kind==='resultTransfer').via;
 const feedback=await ssa(via,{trace:guest.handle});
 const modeled=feedback.rows.items.find(x=>x.va===transfer.call.site);
 assert.deepEqual(modeled.call,transfer.call);
 assert.equal(modeled.types['RAX.'+transfer.call.site.slice(2)],'void*');
 const rendered=await slice('decompile_function',{va:via,trace:guest.handle});
 assert.ok(rendered.code.includes('memmove(rcx, rdx, r8)'));
 assert.ok(rendered.code.includes(value.type+'* + 0x10'));
 assert.equal((await ssa(via)).rows.items.find(x=>x.va===transfer.call.site).call,null);
 save('wrapper-vm.json',{entry,stop:wrapperRun.stop,steps:wrapperRun.steps,instructions:wrapperRun.instructions,
   inputTypes:guest.inputTypes,resolved,transfer});
 save('Move.vm.ssa.json',feedback);
 save('Move.vm.txt',rendered.code);
 await call('unload',{handle:guest.handle});
 // Exercise the PE's own import thunk against its mapped empty container.
 // Offset by one byte to force a backwards overlapping move, then split
 // during a pending write. Use bytes from .data as the reference result.
 const dst='0x'+(BigInt(source)+1n).toString(16);
 const modelFrame=(va,args,summaries)=>call('frame_create',{handle,va,args,summaries});
 const move=await modelFrame(transfer.va,[dst,source,'64']);
 await call('watch_write',{handle:move.handle,address:dst,size:64});
 const hit=await execute(move.handle);
 assert.equal(hit.stop,'WatchpointHit');
 assert.equal(hit.activeSummary,'memmove');
 const frozen=(await call('snapshot_create',{handle:move.handle})).handle;
 const cloned=await call('snapshot_fork',{handle:frozen});
 await assert.rejects(call('resume',{handle:cloned.handle,event:hit.eventId}),/StaleEvent/);
 const read=async(h,addr)=>(await call('memory_read',{handle:h,address:addr,size:8})).value;
 const before=await read(frozen,'0x'+(BigInt(dst)+48n).toString(16));
 await call('resume',{handle:cloned.handle,event:cloned.eventId});
 await call('watch_clear',{handle:cloned.handle});
 assert.equal((await execute(cloned.handle,1)).stop,'BudgetExhausted');
 assert.equal((await execute(cloned.handle)).stop,'Returned');
 for(let i=0;i<64;i+=8){
   const at='0x'+(BigInt(dst)+BigInt(i)).toString(16);
   assert.equal(BigInt(await read(cloned.handle,at)),Buffer.from(initial.hex,'hex').readBigUInt64LE(i));
 }
 assert.equal(await read(frozen,'0x'+(BigInt(dst)+48n).toString(16)),before);
 await call('resume',{handle:move.handle,event:hit.eventId,skip:true});
 await call('watch_clear',{handle:move.handle});
 assert.equal((await execute(move.handle)).last.call.edited,true);
 for(const h of [move.handle,cloned.handle,frozen])await call('unload',{handle:h});
 const bound=await modelFrame(transfer.va,[source,source,'80'],[{va:transfer.va,model:'return_rcx'}]);
 assert.equal((await call('function_summary',{handle:bound.handle,va:transfer.va})).provider,'binding');
 assert.equal((await execute(bound.handle)).last.call.model,'return_rcx');
 assert.equal((await call('function_summary',{handle,va:transfer.va})).provider,'crt');
 await call('unload',{handle:bound.handle});
 await assert.rejects(modelFrame(transfer.va,[],[{va:transfer.va,model:'unknown'}]),/InvalidSummaryBinding/);
 console.log('PASS CRT import, full UE wrapper, SSA round trip, overlapping transfer, snapshot resume and binding',
   wrapperRun.instructions,transfer.call.site);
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
 await call('unload',{handle:jmap});
 assert.equal((await call('image_close',{handle})).closed,true);
 console.log('PASS catalog flow, UE layout, fields, aliases, limits and subsystem',entry,native,copy,source,lookup.fn);
}finally{await c.close()}
