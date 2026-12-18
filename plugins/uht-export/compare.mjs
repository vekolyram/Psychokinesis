import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
const [before,after]=process.argv.slice(2);
function load(dir){
  const read=file=>fs.readFileSync(path.join(dir,file),'utf8');
  const files=new Map(),rows=new Map();
  for(const row of read('index.tsv').trimEnd().split('\n').slice(1)){
    const [name,view,file,line,,wrapper,target,complete]=row.split('\t');
    if(!line)continue;
    if(!files.has(file))files.set(file,read(file).split(/\r?\n/));
    const lines=files.get(file),k=Number(line);
    assert.ok(lines[k].includes('// PK |'));
    const start=view==='reviewed'?k+2:k+3;
    const end=lines.findIndex((x,i)=>i>=start&&x===(view==='reviewed'?'}':'#else'));
    assert.ok(end>=start,name);
    const code=lines.slice(start,end).map(s=>s.trimEnd()).join('\n').trim();
    rows.set(name,{view,wrapper,target,complete:complete==='true',code});
  }
  return {rows,summary:JSON.parse(read('summary.json')),review:JSON.parse(read('_analysis/review.json'))};
}
const a=load(before),b=load(after);
assert.equal(a.summary.exe,b.summary.exe);
assert.equal(a.summary.jmap,b.summary.jmap);
assert.deepEqual(a.review,b.review);
const same=[],newTargets=[],lost=[],reviewed=[],conflicts=[];
for(const [key,v] of a.rows){
  const w=b.rows.get(key);assert.equal(w.wrapper,v.wrapper);
  if(v.view==='reviewed'){assert.equal(w.code,v.code);reviewed.push(key);continue}
  if(!v.target&&w.target)newTargets.push(key);
  if(v.target&&!w.target)lost.push(key);
  if(v.target&&w.target&&v.target!==w.target)conflicts.push(key);
  if(v.target&&v.target===w.target&&v.complete&&w.complete)same.push(key);
}
function count(set,keys){
  const source=keys.map(k=>set.rows.get(k).code).join('\n');
  const hits=re=>[...source.matchAll(re)].length;
  return {functions:keys.length,lines:source.split('\n').length,
    registers:hits(/\b(?:[re](?:[abcd]x|[sb]p|[sd]i)|[abcd][lh]|r(?:[89]|1[0-5])[dwb]?|xmm\d+)\b/gi),
    rawMemory:hits(/\bu\d+\[/g),anonymous:hits(/\bsub_[0-9a-f]+\b/g),gotos:hits(/\bgoto\b/g),
    fields:hits(/\b(?:this|self)->\w+/g)};
}
function summary(x){
  const native=[...x.rows.values()].filter(r=>r.target);
  return {native:native.length,completeNative:native.filter(x=>x.complete).length,partial:x.summary.partial};
}
const delta={before:summary(a),after:summary(b),reviewed:reviewed.length,
  sameComplete:{before:count(a,same),after:count(b,same)},added:newTargets.length,removed:lost,conflicts};
fs.writeFileSync(path.join(after,'comparison.json'),JSON.stringify(delta,null,2));
console.log(delta);
