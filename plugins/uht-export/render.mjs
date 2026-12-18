import {summaries,project} from './cpp.mjs';
const started=performance.now();
import fs from 'node:fs';
import path from 'node:path';
import {scan} from './scan.mjs';
const [root,out]=process.argv.slice(2);
if(!out || !root)throw Error('Supply UHT root and a separate output directory');
for(const [a,b] of [[root,out],[out,root]]){
  const rel=path.relative(a,b);
  if(!path.isAbsolute(rel) && rel!=='..' && !rel.startsWith('..'+path.sep))
    throw Error('Keep source and output trees disjoint');
}
const raw=path.join(out,'_analysis');
const read=file=>JSON.parse(fs.readFileSync(path.join(raw,file+'.json'),'utf8'));
const {methods,exe,jmap}=read('bindings');
const {files,methods:current}=scan(root);
const review=fs.existsSync(path.join(raw,'review.json'))?read('review'):{};
const views=fs.existsSync(path.join(raw,'views.json'))?read('views'):{};
const transfers=fs.existsSync(path.join(raw,'transfers.json'))?read('transfers'):{};
const library=summaries(review,read,methods);
const projections=[];
const edits=new Map(),index=[];
for(const m of methods){
  if(m.status!=='header-only' && ['type','file','start','end','stub'].some(k=>current[m.id]?.[k]!==m[k]))
    throw Error('Source changed. Collect again: '+m.file);
  if(!m.status)m.status='unbound';
  if(m.status!=='wrapper')continue;
  const patch=review[m.type];
  if(patch && (patch.exe!==exe || patch.jmap!==jmap || patch.wrapper!==m.wrapper ||
      !m.direct.some(d=>d.target===patch.target)))throw Error('Review mismatch '+m.type);
  const native=patch?.target??m.candidate;
  const evidence=views[m.type]??patch?.evidence??(native?'candidate-'+m.id:m.wrapper);
  if(!/^[\w-]+$/.test(evidence))throw Error('Unsafe evidence path');
  const d=read(evidence);
  if(d.entry!==(native??m.wrapper))throw Error('Wrong entry '+m.type);
  const text=files.get(m.file);
  const nl=text.includes('\r\n')?'\r\n':'\n';
  const mode=patch?'reviewed':d.semantic?.code?'UE semantic view':native?'native candidate':'UE wrapper only';
  m.view=mode;m.evidence=evidence;m.target=native;m.viewComplete=d.complete;
  const tag='    // PK | '+mode+' | '+m.wrapper+(native?' -> '+native:'')+
    (d.complete?'':' | partial CFG')+' | _analysis/'+evidence+'.json';
  const projection=native?project(d,m,text,library):null;
  if(projection?.ast||projection?.edits.length)projections.push({symbol:m.type,entry:d.entry,reviewed:!!patch,...projection});
  const transferred=transfers[m.type];
  if(transferred && (transferred.target!==native||!review[transferred.source]))throw Error('Stale transfer');
  const code=transferred?transferred.body.split('\n').map(l=>'    '+l).join('\n'):d.semantic?.code??projection?.code??d.code;
  const lines=code.split('\n');
  if(!transferred && (native || d.semantic?.code) && lines.at(-1)==='}' && (lines[0].endsWith('{') || lines[1]==='{')){
    lines.splice(0,lines[1]==='{'?2:1);
    lines.pop();
  }
  const body=patch?[tag,'    // '+patch.note,...patch.body.split('\n').map(l=>'    '+l)]:
    [tag,transferred?'    // Inferred from '+transferred.source+' via matched HIR. See _analysis/transfers.json.':m.abiWarning?'    // Uncertain ABI or reduced budget. Raw native view only.':'    // Analysis view only. Original UHT stub remains active.',
      '#if 0',...lines.map(l=>'    '+l),'#else',
      text.slice(m.start+1,m.end).trimEnd().replace(/^\r?\n/,'').replace(/\r/g,''),'#endif'];
  if(!edits.has(m.file))edits.set(m.file,[]);
  edits.get(m.file).push({m,body:nl+body.join(nl)+nl+text.slice(text.lastIndexOf('\n',m.start)+1,m.start).match(/^\s*/)[0]});
}
for(const [file,text] of files){
  let src=text,at=0,line=1;
  const parts=[];
  for(const {m,body} of (edits.get(file)??[]).sort((a,b)=>a.m.start-b.m.start)){
    if(at>m.start)throw Error('Overlapping spans '+file);
    const prefix=src.slice(at,m.start+1);
    line+=prefix.split('\n').length-1;
    m.outputLine=line;
    parts.push(prefix,body);
    line+=body.split('\n').length-1;
    at=m.end;
  }
  const dest=path.join(out,file);
  fs.mkdirSync(path.dirname(dest),{recursive:true});
  const output=parts.join('')+text.slice(at);
  if(!fs.existsSync(dest)||fs.readFileSync(dest,'utf8')!==output)fs.writeFileSync(dest,output);
}
for(const m of methods){
  index.push([m.type,m.view??m.status,m.file,m.outputLine??'',m.line,m.wrapper,m.target,m.viewComplete,
    m.evidence?'_analysis/'+m.evidence+'.json':'',m.reason??m.note].join('\t'));
}
fs.writeFileSync(path.join(out,'index.tsv'),'symbol\tview\tfile\texportLine\toriginalLine\twrapper\ttarget\tcomplete\tevidence\tnote\n'+index.join('\n')+'\n');
const counts=Object.fromEntries(Object.entries(Object.groupBy(methods,m=>m.view??m.status)).map(([k,v])=>[k,v.length]));
fs.writeFileSync(path.join(out,'summary.json'),JSON.stringify({exe,jmap,counts,partial:methods.filter(m=>m.viewComplete===false).length},null,2));
fs.writeFileSync(path.join(raw,'cpp.json'),JSON.stringify({projections,renderMs:performance.now()-started,maps:[...library.maps]},null,2));
console.log(counts);
