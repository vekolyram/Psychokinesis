import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
export function client(root,faster=false){
  const child=spawn('dotnet',[fileURLToPath(new URL('../src/Psychokinesis.Host/bin/Release/net10.0/Psychokinesis.Host.dll',import.meta.url))],{
    env:{...process.env,PK_DATA:root,PK_FASTER:faster?'1':'0'},stdio:['pipe','pipe','inherit']});
  const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
  let seq=0;
  const send=(method,params,id)=>child.stdin.write(JSON.stringify({jsonrpc:'2.0',method,params,id})+'\n');
  async function rpc(method,params={}){
    send(method,params,++seq);
    const {value}=await lines.next();
    assert.ok(value,'host terminated');
    const reply=JSON.parse(value);
    assert.equal(reply.id,seq);
    assert.ok(!reply.error,JSON.stringify(reply.error));
    return reply.result;
  }
  async function call(name,args={}){
    const r=await rpc('tools/call',{name,arguments:args});
    if(r.isError)throw Error(name+' '+r.content[0].text);
    return JSON.parse(r.content[0].text);
  }
  async function init(){
    const info=await rpc('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'psychokinesis-plugin',version:'1'}});
    assert.ok(info.capabilities.tools);
    send('notifications/initialized',{});
    const tools=(await rpc('tools/list')).tools;
    assert.ok(tools.find(t=>t.name==='image_open').inputSchema.required.includes('path'));
    await rpc('ping');
  }
  async function close(){const done=once(child,'exit');child.stdin.end();assert.equal((await done)[0],0);}
  return {call,init,close,rpc,send,pid:child.pid,lastId:()=>seq};
}
