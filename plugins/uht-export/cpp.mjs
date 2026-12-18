// Typed C++ subset. Only replace a whole body when every HIR operation is
// accounted for. Other bodies can still use local field and call projections.
const ref=(type,name)=>({kind:'reference',type,name});
const literal=(type,value)=>({kind:'literal',type,value});
const cast=(type,arg)=>arg.type===type?arg:{kind:'cast',type,arg};
const clean=t=>t.replace(/\/Script\/\w+\./g,'').replace(/^Bool$/,'bool');
function member(n){
  const base={kind:'member',type:clean(n.type),name:n.name};
  if(!n.part)return base;
  const type=n.part==='Data'?(base.type==='FString'?'TCHAR':base.type.slice(7,-1))+'*':'int32';
  return {kind:'method',type,base,name:n.part==='Data'?'GetData':n.part,args:[]};
}
export function print(n){
  switch(n.kind){
    case 'member':return 'this->'+n.name;
    case 'reference':return n.name;
    case 'literal':return String(n.value);
    case 'cast':return 'static_cast<'+n.type+'>('+print(n.arg)+')';
    case 'compare':return print(n.left)+' '+n.op+' '+print(n.right);
    case 'method':return print(n.base)+'.'+n.name+'('+n.args.map(print).join(', ')+')';
    case 'return':return 'return '+print(n.value)+';';
    case 'assign':return print(n.left)+' = '+print(n.value)+';';
    default:throw Error('Unknown AST node');
  }
}
function signature(m,src){
  const line=src.slice(src.lastIndexOf('\n',m.start)+1,m.start).trim();
  const match=line.match(/^([\w *]+?)\s+\w+::\w+\(([^()<>]*)\)(?: const)?$/);
  if(!match)return;
  const args=match[2]?match[2].split(',').map(p=>p.trim().match(/^(\w+\*?)(&?)\s+(\w+)$/)):[];
  if(args.some(x=>!x))return;
  return {result:match[1],args:args.map(([,type,out,name])=>({type,out:!!out,name}))};
}
const abi=[['RCX','ECX','CX','CL'],['RDX','EDX','DX','DL'],['R8','R8D','R8W','R8B'],['R9','R9D','R9W','R9B']];
function leaf(d,m,src){
  const ops=d.lower?.ops,sig=signature(m,src);
  if(!ops||!sig||m.abiWarning||!d.complete||ops.some(i=>!i.plain)||ops.at(-1).op!=='RET'||ops.at(-1).args.length)return;
  const args=d.binding?.receiver?[null,...sig.args]:sig.args;
  const vars=new Map();
  const get=r=>args[abi.findIndex(group=>group.includes(r))];
  let cmp,stmt;
  for(const i of ops.slice(0,-1)){
    if(stmt)return;
    const [x,y]=i.args;
    const field=d.lower.nodes.find(n=>n.site===i.site&&n.kind==='field');
    function val(o){
      if(o?.kind==='Memory'&&field)return member(field);
      if(o?.kind==='Constant'&&Number.isSafeInteger(o.displacement))return literal('int',o.displacement);
      if(o?.kind!=='Register')return;
      const a=get(o.reg);
      return vars.get(o.reg)??(a&&!a.out?ref(a.type,a.name):undefined);
    }
    if(i.op==='CMP'){
      const left=val(x),right=val(y);
      if(!left||!right)return;
      cmp={left,right};continue;
    }
    if(x?.kind==='Register'&&['AL','EAX','RAX'].includes(x.reg)){
      let v;
      if(i.op==='XOR'&&x.reg===y.reg&&y.kind==='Register')v=literal('int',0);
      else if(['MOV','MOVZX'].includes(i.op))v=val(y);
      else if(cmp&&['SETG','SETNZ','SETNE','SETE','SETZ'].includes(i.op)){
        const op=i.op==='SETG'?'>':['SETNZ','SETNE'].includes(i.op)?'!=':'==';
        if(op==='>'&&cmp.left.type!=='int32')return;
        v={kind:'compare',type:'bool',op,...cmp};
        if(cmp.left.type.startsWith('E')&&cmp.right.type==='int')v.right=cast(cmp.left.type,cmp.right);
      }
      if(!v)return;
      vars.clear();cmp=null;
      vars.set(x.reg,v);
      if(i.op==='MOVZX'&&y.bits===8)vars.set('AL',v);
      continue;
    }
    if(i.op!=='MOV'||x?.kind!=='Memory'||x.indexed||sig.result!=='void')return;
    const a=get(x.reg),value=val(y);
    const left=field?member(field):a?.out&&x.displacement===0?ref(a.type,a.name):null;
    if(!left||!value||left.kind==='method'||left.type.includes('/')||left.type.includes('<'))return;
    if(left.type.endsWith('*')&&left.type!==value.type)return;
    stmt={kind:'assign',left,value:cast(left.type,value)};
  }
  if(!stmt&&sig.result!=='void'){
    const v=vars.get('AL')??vars.get('EAX')??vars.get('RAX');
    if(v&&!sig.result.includes('*'))stmt={kind:'return',value:sig.result==='bool'&&v.kind==='literal'?literal('bool',!!v.value):cast(sig.result,v)};
  }
  return stmt?{kind:'function',...sig,name:m.name,body:[stmt]}:null;
}

// Learn a typed helper summary from independent reviewed examples. A TMap
// index is not a pointer, so never rewrite it as UE Find().
export function summaries(review,read,methods){
  const votes=new Map(),names=new Map();
  for(const m of methods){
    const r=review[m.type];if(!r)continue;
    names.set(r.target,m.owner+'_'+m.name);
    const d=read(r.evidence??'candidate-'+m.id);
    for(const n of d.lower?.nodes??[]){
      const c=n.container;
      if(!c?.type.startsWith('TMap<')||!r.body.includes(c.name+'.Find(')||n.args[2]?.kind!=='address')continue;
      const key=n.target+'|'+c.type;
      if(!votes.has(key))votes.set(key,new Set());
      votes.get(key).add(m.type);
    }
  }
  return {names,maps:new Set([...votes].filter(([,v])=>v.size>=2).map(([k])=>k))};
}
export function project(d,m,src,library){
  const ast=leaf(d,m,src);
  if(ast)return {ast,code:ast.body.map(s=>'  '+print(s)).join('\n'),edits:[]};
  const lines=d.code.split('\n'),edits=[];
  if(m.abiWarning)return {code:d.code,edits};
  const positions=new Map(d.lineVa.map((pc,k)=>[pc,k]));
  for(const n of d.lower?.nodes??[]){
    const k=positions.get(n.site);
    if(k==null)continue;
    const line=lines[k];
    if(n.kind==='field'&&/^\w+$/.test(n.name)){
      const delta=n.offset?' + 0x'+n.offset.toString(16):'';
      const expr=member(n);
      if(expr.kind==='method'&&expr.name==='GetData'&&expr.base.type==='FString')continue;
      for(const base of [n.register,'self']){
        const text='u'+n.bits+'['+base+delta+']';
        if(!line.includes(text)||line.includes('"')||n.part&&line.trimStart().startsWith(text+' ='))continue;
        lines[k]=line.replace(text,print(expr));
        edits.push({site:n.site,expr});break;
      }
    }
    if(n.kind!=='call')continue;
    const c=n.container;
    const key=n.args[2];
    const arg=d.optimization?.variables?.[1];
    const keyName=key?.kind==='address'?key.name:
      key?.kind==='input'&&key.name==='RDX'&&d.binding?.receiver&&arg?.type==='FString*'?'*'+arg.name:null;
    if(c&&library.maps.has(n.target+'|'+c.type)&&keyName){
      const expr={kind:'method',type:'int32',base:member(c),name:'FindIndexByHash',
        args:[ref('uint32','edx'),ref('FString',keyName)]};
      const pattern=new RegExp('sub_'+n.target.slice(2)+'\\([^;]*\\);$');
      if(pattern.test(line)){
        lines[k]=line.replace(pattern,print(expr)+'; /* inferred index helper */');
        edits.push({site:n.site,expr});
      }
    }
    if(library.names.has(n.target)&&line.includes(library.names.get(n.target)+'('))
      edits.push({site:n.site,reviewedCall:n.target});
  }
  return {code:lines.join('\n'),edits};
}
