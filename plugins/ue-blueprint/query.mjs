import fs from 'node:fs'
import path from 'node:path'
import {createInterface} from 'node:readline'
import {flow,expr} from './kismet.mjs'
const [folder,tool,id,offset]=process.argv.slice(2)
const root=path.resolve(folder)
function file(f){
 const full=path.resolve(root,f)
 if(!full.startsWith(root+path.sep))throw Error('Outside index')
 return full
}
async function* rows(table){
 const stream=fs.createReadStream(file(table+'.tsv'),{encoding:'utf8'})
 const lines=createInterface({input:stream,crlfDelay:Infinity})
 try{let fields
 for await(let line of lines){
  const parts=line.split('\t')
  if(!fields){fields=parts;continue}
  yield Object.fromEntries(fields.map((f,i)=>[f,parts[i]]))
 }}finally{lines.close();stream.destroy()}
}
const tools={
 bp_calls:'Outgoing references by exact caller ID, including native overrides and callback candidates.',
 bp_callers:'Incoming references by exact callee ID, wrapper VA or native body VA.',
 bp_find:'Find Blueprint functions by substring.',
 bp_cdo:'Read class defaults by exact class ID or card name. Nearest serialized property wins. Returns inherited Blueprint sources.',
 bp_code:'Read Kismet pseudocode by exact function ID.',
 bp_flow:'Find a possible bytecode path in one function from start to goal using the execution stack.'
}
async function run(t,{id,start=0,goal,cursor=0,limit=40}){
 if(!Object.hasOwn(tools,t)||typeof id!=='string'||!id||!Number.isInteger(cursor)||cursor<0||!Number.isInteger(limit)||limit<1||limit>128)throw Error('Invalid tool or arguments')
 const items=[]
 let skipped=0,bytes=0
 function push(row){
  if(skipped++<cursor)return true
  if(items.length>=limit)return false
  let n=Buffer.byteLength(JSON.stringify(row))
  if(items.length&&bytes+n>22000)return false
  items.push(n>22000?{truncated:true,preview:JSON.stringify(row).slice(0,3000)}:row);bytes+=n
  return true
 }
 const page=more=>({items,next:more?cursor+items.length:null})
 if(t==='bp_cdo'){
  let classes=new Map(),matches=[]
  for await(let r of rows('defaults')){
   classes.set(r.class,r)
   if(r.class===id||r.cardName===id)matches.push(r.class)
  }
  if(matches.length!==1)return {matches:matches.slice(0,64),count:matches.length}
  let c=matches[0],seen=new Set(),used=new Set()
  while(classes.has(c)&&!seen.has(c)){
   seen.add(c)
   const data=JSON.parse(fs.readFileSync(file(classes.get(c).file),'utf8'))
   for(let [property,value] of Object.entries(data.serialized)){
    if(used.has(property))continue
    used.add(property)
    if(!push({property,value,source:c}))return page(true)
   }
   c=data.parent
  }
  return {...page(false),unresolvedParent:c}
 }
 let table=t==='bp_calls'?'calls':t==='bp_callers'?'callers':'functions'
 for await(let r of rows(table)){
  if(t==='bp_flow'||t==='bp_code'){
   if(r.function!==id)continue
   const pkg=r.file.slice('Source/'.length,-4)
   const list=JSON.parse(fs.readFileSync(file('raw/'+pkg+'.json'),'utf8'))
   const f=list.find(o=>o.Type==='Function'&&id.endsWith(':'+o.Name))
   let body=f.ScriptBytecode??[]
   if(t==='bp_flow'){
    if(!Number.isInteger(goal)||!Number.isInteger(start))throw Error('Supply integer start and goal')
    const walk=flow(f,start,goal)
    if(!walk)return {status:'No path within traversal limits'}
    const byOffset=new Map(body.map(x=>[x.StatementIndex,x]))
    body=walk.map(i=>byOffset.get(i))
   }
   for(let x of body)if(!push({offset:x.StatementIndex,code:expr(x)}))return page(true)
   return page(false)
  }
  if(t==='bp_calls'?r.caller!==id:t==='bp_callers'?![r.callee,r.wrapper,r.nativeBody].includes(id):!r.function.toLowerCase().includes(id.toLowerCase()))continue
  if(!push(r))return page(true)
 }
 return page(false)
}
if(tool){
 console.log(JSON.stringify(await run(tool,{id,goal:offset===undefined?undefined:Number(offset),start:Number(process.argv[6]??0)}),null,2))
}else{
 const input=createInterface({input:process.stdin,crlfDelay:Infinity})
 for await(let line of input){
  let q
  try{
   q=JSON.parse(line)
   if(q.id==null)continue
   let result
   if(q.method==='initialize')result={protocolVersion:q.params.protocolVersion,serverInfo:{name:'ue-blueprint',version:'1.0.0'},capabilities:{tools:{}}}
   else if(q.method==='ping')result={}
   else if(q.method==='tools/list')result={tools:Object.entries(tools).map(([name,description])=>({name,description,inputSchema:{type:'object',properties:{id:{type:'string'},cursor:{type:'integer',minimum:0},limit:{type:'integer',minimum:1,maximum:128},...(name==='bp_flow'?{start:{type:'integer'},goal:{type:'integer'}}:{})},required:name==='bp_flow'?['id','start','goal']:['id']}}))}
   else if(q.method==='tools/call')result={content:[{type:'text',text:JSON.stringify(await run(q.params.name,q.params.arguments))}]}
   else throw Error('Unsupported method')
   console.log(JSON.stringify({jsonrpc:'2.0',id:q.id,result}))
  }catch(e){console.log(JSON.stringify({jsonrpc:'2.0',id:q?.id??null,error:{code:-32602,message:e.message}}))}
 }
}
