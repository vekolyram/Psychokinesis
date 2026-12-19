import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
const root=process.argv[2],raw=path.join(root,'_analysis');
const read=name=>JSON.parse(fs.readFileSync(path.join(raw,name+'.json'),'utf8'));
const review=read('review');
const stats={trees:0,multiBlockComplete:0,hidden:0,tails:0,closedWithTail:0,aliasFunctions:0,complete:0,warnings:0,kinds:{}};
function visit(s){
  assert.ok(s.kind&&s.data&&s.site);
  stats.kinds[s.kind]=(stats.kinds[s.kind]??0)+1;
  for(const group of [s.data.body,s.data.yes,s.data.no])if(Array.isArray(group))group.forEach(visit);
}
for(const m of read('bindings').methods.filter(m=>m.candidate)){
  const d=read(review[m.type]?.evidence??'candidate-'+m.id);
  assert.equal(d.ast.entry,m.candidate);
  assert.equal(d.ast.kind,'Function');
  d.ast.body.forEach(visit);
  stats.trees++;
  if(d.complete)stats.complete++;
  if(m.abiWarning)stats.warnings++;
  if(d.aliases)stats.aliasFunctions++;
  if(d.blocks>1&&d.complete)stats.multiBlockComplete++;
  assert.equal(d.code.split('\n').length,d.lineVa.length);
  for(const [,target] of d.code.matchAll(/goto (L_\w+)/g))assert.ok(d.code.includes(target+':'));
  if(d.optimization.hiddenResult){
    assert.match(d.code,/return \*resultBuffer;/);
    assert.ok(d.ast.signature.args.some(x=>x.name==='resultBuffer'));
    stats.hidden++;
  }
  if(d.tailCalls.length){
    for(const t of d.tailCalls)assert.ok(d.calls.tailCandidates.some(c=>c.target===t.target&&c.sites.includes(t.site)));
    stats.tails++;
    if(d.exits.every(x=>x.reason==='outside'&&d.tailCalls.some(t=>t.target===x.va)))stats.closedWithTail++;
  }
}
assert.ok(stats.hidden&&stats.tails&&stats.multiBlockComplete);
console.log(stats);
fs.writeFileSync(path.join(root,'ast-summary.json'),JSON.stringify(stats,null,2));
