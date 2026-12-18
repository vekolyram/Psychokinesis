import fs from 'node:fs';
import path from 'node:path';

function mask(s){
  return s.replace(/\/\/[^\n]*|\/\*[^]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g,
    x=>x.replace(/[^\r\n]/g,' '));
}
function close(s,open){
  let depth=1;
  for(let i=open+1;i<s.length;i++){
    if(s[i]==='{')depth++;
    if(s[i]==='}' && !--depth)return i;
  }
  throw Error('Unbalanced braces');
}
export function scan(root){
  const files=new Map(), methods=[],decls=new Map();
  function walk(dir){
    for(const d of fs.readdirSync(dir,{withFileTypes:true})){
      const file=path.join(dir,d.name);
      if(d.isSymbolicLink())throw Error('Links not supported: '+file);
      if(d.isDirectory()){walk(file);continue}
      if(!/\.(cpp|h|cs)$/.test(file))continue;
      const rel=path.relative(root,file).split(path.sep).join('/');
      const text=fs.readFileSync(file,'utf8'),code=mask(text);
      files.set(rel,text);
      const module=rel.includes('/')?rel.split('/')[0]:path.basename(path.resolve(root));
      function record(owner,name,start,end,header){
        const type='/Script/'+module+'.'+owner.replace(/^[AUFI]/,'')+':'+name.replace(/_Implementation$/,'');
        const item={file:rel,line:text.slice(0,start).split('\n').length,owner,name,type,start,end};
        if(header){
          if(!decls.has(type))decls.set(type,[]);
          decls.get(type).push(item);
        }
        if(end!=null){
          const body=text.slice(start+1,end).trim();
          item.stub=!body || /^return\s+(?:NAME_None|TEXT\(""\)|\w+::\w+|\w+\{\}|false|true|nullptr|NULL|0(?:\.0+f?)?|[\w:<>, *]+\(\)|\{\})\s*;$/.test(body);
          methods.push(item);
        }
      }
      const def=/^[ \t]*[\w:<>,*& \t]*?\b(\w+)::(\w+)\s*\([^;{}]*\)\s*(?:const\s*)?\{/gm;
      for(const m of code.matchAll(def)){
        if(m[1]===m[2])continue;
        const pos=m.index+m[0].length-1;
        record(m[1],m[2],pos,close(code,pos),false);
      }
      if(!rel.endsWith('.h'))continue;
      for(const c of code.matchAll(/\b(?:class|struct)\s+(?:\w+_API\s+)?(\w+)\s*(?:final\s*)?(?::[^;{]*)?\{/g)){
        const off=c.index+c[0].length,body=code.slice(off,close(code,off-1));
        for(const m of body.matchAll(/\bUFUNCTION\s*\([^\n]*\)\s*[\w:<>,*&\s]+?\b(\w+)\s*\([^;{}]*\)\s*(?:const\s*)?(?:override\s*)?([;{])/g)){
          const pos=off+m.index+m[0].length-1;
          record(c[1],m[1],pos,m[2]==='{'?close(code,pos):null,true);
        }
      }
    }
  }
  walk(root);
  const counts=new Map();
  for(const m of methods)counts.set(m.type,(counts.get(m.type)||0)+1);
  for(const m of methods){
    const h=decls.get(m.type);
    if(!m.stub)m.status='preserved';
    else if(h?.length!==1 || counts.get(m.type)!==1 || h[0].owner!==m.owner)m.status='unconfirmed';
    else {m.header=h[0].file;m.declaration=h[0].line}
  }
  return {files,methods,decls};
}
