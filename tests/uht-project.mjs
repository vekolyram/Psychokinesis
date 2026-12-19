import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {rewriteNativeIds} from '../plugins/uht-export/identifiers.mjs';

const out=process.argv[2];
if(!out)throw Error('Supply project directory');
const read=f=>fs.readFileSync(path.resolve(out,f),'utf8');
const json=f=>JSON.parse(read(f));
const table=f=>read(f+'.tsv').replace(/\r?\n$/,'').split(/\r?\n/).slice(1).map(l=>l.split('\t'));
const stats=json('project.json'),patches=json('manual.json'),native=json('native-manual.json');
const symbols=new Map(table('names').filter(([addr])=>addr).map(([,original,name])=>[original,name]));
assert.equal(symbols.size,stats.named);
const names=new Set(symbols.values());
const renamed=text=>rewriteNativeIds(text,va=>symbols.get('sub_'+va.slice(2)));
assert.equal(rewriteNativeIds('sub_AB("sub_ab"); // sub_ab\n/* sub_ab */ xsub_ab',va=>va==='0xab'?'Known':null),
  'Known("sub_ab"); // sub_ab\n/* sub_ab */ xsub_ab');
const sources=new Map();
const lines=f=>{
  if(!sources.has(f))sources.set(f,read('Source/'+f).split(/\r?\n/));
  return sources.get(f);
};
const funcs=table('functions'),helpers=table('helpers'),tasks=table('review-queue');
assert.equal(funcs.length,stats.roots);
assert.equal(stats.directWritten,stats.direct);
assert.equal(stats.failed,0);
assert.equal(stats.manual,Object.keys(patches).length);
assert.equal(stats.nativeManual,Object.keys(native).length);
for(const [name,va,file,line,mode,evidence] of funcs){
  assert.match(lines(file)[+line],/\/\/ PK \|/);
  assert.equal(json(evidence).entry,va);
  if(mode==='reviewed'){
    const patch=json(path.join(path.dirname(evidence),'review.json'))[name];
    assert.equal(patch.target,va);
    assert.equal(lines(file).slice(+line+2,+line+2+patch.body.split('\n').length).map(s=>s.slice(4)).join('\n'),patch.body);
  }
  if(mode==='manual'){
    assert.equal(patches[name].target,va);
    assert.ok(lines(file)[+line+1].includes(patches[name].note));
    const body=renamed(patches[name].body).split('\n');
    assert.deepEqual(lines(file).slice(+line+2,+line+2+body.length).map(s=>s.slice(4)),body);
  }
}
const entries=new Map();
for(const [va,level,file,line,status] of helpers){
  assert.ok(!entries.has(va),va);entries.set(va,{file,line,status});
  if(+level>stats.depth){assert.equal(status,'depth-limit');continue}
  assert.ok(file.endsWith('.native.cpp'),va);
  const sig=lines(file)[+line-1];
  assert.ok(sig.includes(renamed('sub_'+va.slice(2))+'(')&&sig.endsWith(' {'),va);
  assert.ok(lines(file.replace(/\.cpp$/,'.h')).includes(sig.slice(0,-2)+';'));
  if(native[va])assert.equal(sig,renamed(native[va].signature)+' {');
}
for(const [caller,from,va,file,line] of table('calls')){
  const entry=entries.get(va);
  assert.ok(entry,caller+' '+va);
  assert.equal(entry.file,file);
  assert.equal(entry.line,line??'');
  if(caller.startsWith('/Script/'))assert.ok(file,caller+' '+va);
}
const defs=new Set();
for(const file of json('files.json')){
  if(!/\.(h|cpp)$/.test(file))continue;
  const code=rewriteNativeIds(lines(file).join('\n'),va=>{
    assert.ok(!symbols.has('sub_'+va.slice(2)),file+' still uses '+va);
  });
  for(const line of code.split('\n')){
    const include=line.match(/^#include "(.+\.native\.h)"$/);
    if(include)assert.ok(fs.existsSync(path.resolve(out,'Source',path.dirname(file),include[1])),line);
    const def=file.endsWith('.native.cpp')&&line.match(/^.+? (\w+)\(.*\) \{$/);
    if(def&&(/^(sub_[a-f0-9]+)$/.test(def[1])||names.has(def[1]))){
      assert.ok(!defs.has(def[1]),def[1]);defs.add(def[1]);
    }
    if(line.trimStart().startsWith('//'))continue;
    for(const [,addr] of line.replace(/\/\*.*?\*\//g,'').matchAll(/\bsub_([a-f0-9]{5,16})\s*\(/g)){
      const e=entries.get('0x'+addr);
      assert.ok(e&&(e.file||file.endsWith('.native.cpp')),file+' '+addr);
    }
  }
}
assert.equal(defs.size,stats.written);
assert.equal(tasks.length,stats.queued);
for(const [i,[symbol,,size]] of tasks.entries()){
  assert.ok(!patches[symbol]);
  if(i)assert.ok(+tasks[i-1][2]>=+size);
}
console.log('PASS',funcs.length,'functions,',defs.size,'helper definitions,',tasks.length,'review candidates');
