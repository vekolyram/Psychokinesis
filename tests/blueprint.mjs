import assert from 'node:assert/strict'
import fs from 'node:fs'
import {spawn} from 'node:child_process'
import {createInterface} from 'node:readline'
import {fileURLToPath} from 'node:url'
import {flow} from '../plugins/ue-blueprint/kismet.mjs'
const root=process.argv[2]
if(!root)throw Error('Pass the indexed KARDS Blueprint directory')
const p=spawn(process.execPath,[fileURLToPath(new URL('../plugins/ue-blueprint/query.mjs',import.meta.url)),root],{stdio:['pipe','pipe','inherit']})
const lines=createInterface({input:p.stdout})[Symbol.asyncIterator]()
let id=0
async function rpc(method,params){
 p.stdin.write(JSON.stringify({jsonrpc:'2.0',method,params,id:++id})+'\n')
 const r=JSON.parse((await lines.next()).value);assert.equal(r.id,id);assert.ok(!r.error,JSON.stringify(r.error));return r.result
}
async function query(name,id,extra={}){
 const result=await rpc('tools/call',{name,arguments:{id,...extra}})
 return JSON.parse(result.content[0].text)
}
try{
 await rpc('initialize',{protocolVersion:'2025-06-18'})
 assert.equal((await rpc('tools/list')).tools.length,6)
 const native='/Script/kards.KardsGameInstance2:AddStaticCard'
 const incoming=await query('bp_callers',native)
 const hit=incoming.items.find(e=>e.caller.endsWith(':LoadAllStaticCards'))
 assert.ok(hit?.wrapper&&hit?.nativeBody)
 assert.ok((await query('bp_callers',hit.nativeBody)).items.some(x=>x.callee===native))
 const index=(await query('bp_find','LoadAllStaticCards')).items.find(x=>x.function===hit.caller)
 assert.equal(index.complete,'true')
 const caller=(await query('bp_callers',hit.caller)).items.find(x=>x.caller.endsWith(':ExecuteUbergraph_BP_Logic'))
 const entry=(await query('bp_callers',caller.caller,{limit:128})).items.find(x=>x.caller.endsWith(':OnLoadingComplete'))
 const path=await query('bp_flow',caller.caller,{start:+entry.entry,goal:+caller.offset})
 assert.match(path.items.at(-1).code,/LoadAllStaticCards/)
 const calls=await query('bp_calls',hit.caller,{limit:128})
 assert.ok(calls.items.some(x=>x.callee===native&&x.offset===hit.offset))
 const code=await query('bp_code',hit.caller,{limit:128})
 assert.ok(code.items.some(x=>x.offset===+hit.offset&&x.code.includes('AddStaticCard')))
 const cdo=await query('bp_cdo','card_event_aans')
 assert.equal(cdo.items.find(x=>x.property==='kredits').value,3)
 assert.ok((await query('bp_calls','/Script/kards.KardsAssetManager:PreloadAll')).items.some(x=>x.kind==='callback-candidate'&&x.callee.endsWith(':OnPreloadComplete')))
 const stats=JSON.parse(fs.readFileSync(root+'/stats.json'))
 assert.equal(stats.opaque,0)
 assert.equal(stats.partial,0)
 assert.deepEqual(flow({ScriptBytecode:[{Token:'EX_PushExecutionFlow',StatementIndex:0,PushingAddress:9},{Token:'EX_PopExecutionFlow',StatementIndex:5},{Token:'EX_Return',StatementIndex:9}]},0,9),[0,5,9])
 console.log('PASS',hit,stats)
}finally{p.stdin.end()}
