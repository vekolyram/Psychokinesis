export const name=x=>typeof x==='string'?x:x?.ObjectName?.split("'")[1]??x?.Name??x?.Text??x?.Path?.join('.')??'?'
const field=x=>name(x?.Property??x)
const list=a=>(a??[]).map(expr).join(', ')
const label=i=>'L'+i
export function expr(x){
 if(!x)return ''
 if(!x.Token)return name(x)
 let t=x.Token.slice(3),v=x.Value
 switch(t){
 case 'Self':return 'this'
 case 'Nothing':return ''
 case 'NoObject':case 'NoInterface':return 'nullptr'
 case 'True':case 'False':return t.toLowerCase()
 case 'IntZero':return '0'
 case 'IntOne':return '1'
 case 'LocalVariable':case 'LocalOutVariable':return field(x.Variable)
 case 'InstanceVariable':return 'this.'+field(x.Variable)
 case 'DefaultVariable':return 'defaults.'+field(x.Variable)
 case 'StructMemberContext':return expr(x.StructExpression)+'.'+field(x.Property)
 case 'ObjectConst':return name(v)
 case 'BitFieldConst':return 'bitfield('+field(x.InnerProperty)+', '+x.ConstValue+')'
 case 'InstanceDelegate':return 'bind(this, '+name(x.FunctionName)+')'
 case 'LetValueOnPersistentFrame':return 'frame.'+field(x.DestinationProperty)+' = '+expr(x.AssignmentExpression)
 case 'Return':return ('return '+expr(x.Expression)).trim()
 case 'Jump':return 'goto '+label(x.CodeOffset)
 case 'ComputedJump':return 'goto *'+expr(x.CodeOffsetExpression)
 case 'JumpIfNot':return 'if (!('+expr(x.BooleanExpression)+')) goto '+label(x.CodeOffset)
 case 'PushExecutionFlow':return 'push_flow('+label(x.PushingAddress)+')'
 case 'PopExecutionFlow':return 'resume_flow()'
 case 'PopExecutionFlowIfNot':return 'if (!('+expr(x.BooleanExpression)+')) resume_flow()'
 case 'EndOfScript':return '// end'
 case 'ClassContext':case 'Context':case 'Context_FailSilent':
   return expr(x.ObjectExpression)+(t==='Context_FailSilent'?'?.':'.')+expr(x.ContextExpression).replace(/^this\./,'')
 case 'InterfaceContext':return expr(x.InterfaceValue)
 case 'DynamicCast':case 'MetaCast':case 'ObjToInterfaceCast':case 'CrossInterfaceCast':case 'InterfaceToObjCast':return t+'<'+name(x.InterfaceClass)+'>('+expr(x.Target)+')'
 case 'Cast':return x.ConversionType+'('+expr(x.Target)+')'
 case 'ArrayGetByRef':return expr(x.ArrayVariable)+'['+expr(x.ArrayIndex)+']'
 case 'SetArray':case 'SetSet':case 'SetMap':return expr(x.AssigningProperty)+' = {'+list(x.Elements)+'}'
 case 'ArrayConst':case 'SetConst':case 'MapConst':return '{'+list(x.Values)+'}'
 case 'StructConst':return name(x.Struct)+'{'+list(x.Properties)+'}'
 case 'SwitchValue':return 'select('+expr(x.IndexTerm)+', '+x.Cases.map(c=>expr(c.CaseIndexValueTerm)+' => '+expr(c.CaseTerm)).join(', ')+', default => '+expr(x.DefaultTerm)+')'
 case 'BindDelegate':return expr(x.Delegate)+' = bind('+expr(x.ObjectTerm)+', '+name(x.FunctionName)+')'
 case 'AddMulticastDelegate':case 'RemoveMulticastDelegate':return expr(x.MulticastDelegate)+(t.startsWith('Add')?'.Add(':'.Remove(')+expr(x.Delegate)+')'
 case 'ClearMulticastDelegate':return expr(x.DelegateToClear)+'.Clear()'
 case 'CallMulticastDelegate':return expr(x.Delegate)+'.Broadcast('+list(x.Parameters)+')'
 }
 if(t.startsWith('Let'))return expr(x.Variable)+' = '+expr(x.Expression??x.Assignment)
 if(x.Function&&x.Parameters)return name(x.Function).replace(':','::')+'('+list(x.Parameters)+')'
 if(v!==undefined)return JSON.stringify(v)
 return 'opaque('+t+')'
}
export function render(f){
 return 'function '+f.Name+'(...) {\n'+(f.ScriptBytecode??[]).map(x=>'  L'+x.StatementIndex+': '+expr(x)+';').join('\n')+'\n}'
}
// The execution-flow stack is part of a node's identity. A latent or computed
// transfer without a known entry point terminates this bounded traversal.
export function flow(fn,start,goal){
 const body=fn.ScriptBytecode,m=new Map(body.map((x,i)=>[x.StatementIndex,i]))
 let q=[{pc:start,stack:[]}],seen=new Set()
 for(let i=0;i<q.length&&i<50000;i++){
   let node=q[i],{pc,stack}=node,key=pc+'/'+stack.join(',')
   if(seen.has(key)||!m.has(pc)||stack.length>48)continue
   seen.add(key)
   if(pc===goal){let a=[];for(let n=node;n;n=n.prev)a.push(n.pc);return a.reverse()}
   const k=m.get(pc),x=body[k],next=body[k+1]?.StatementIndex,add=(addr,s=stack)=>q.push({pc:addr,stack:s,prev:node})
   switch(x.Token){
    case 'EX_Return':case 'EX_EndOfScript':case 'EX_ComputedJump':break
    case 'EX_Jump':add(x.CodeOffset);break
    case 'EX_JumpIfNot':add(x.CodeOffset);add(next);break
    case 'EX_PushExecutionFlow':add(next,[...stack,x.PushingAddress]);break
    case 'EX_PopExecutionFlowIfNot':add(next);if(stack.length)add(stack.at(-1),stack.slice(0,-1));break
    case 'EX_PopExecutionFlow':if(stack.length)add(stack.at(-1),stack.slice(0,-1));break
    default:add(next)
   }
 }
 return null
}
