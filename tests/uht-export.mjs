import {scan} from '../plugins/uht-export/scan.mjs';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
const root=fs.mkdtempSync(path.join(os.tmpdir(),'pk-uht-'));
try{
  fs.writeFileSync(path.join(root,'Widget.h'),[
    'class DEMO_API UWidget : public UObject {',
    '  UFUNCTION(BlueprintCallable)',
    '  void Reset();',
    '  UFUNCTION()',
    '  bool Inline() const { return false; }',
    '  UFUNCTION()',
    '  void Original();',
    '};'].join('\n'));
  fs.writeFileSync(path.join(root,'Widget.cpp'),[
    'UWidget::UWidget() {}','// void UWidget::Ghost() {}',
    'void UWidget::Reset() {}','void UWidget::Original() { Log("}"); }'].join('\n'));
  const {methods}=scan(root);
  assert.equal(methods.length,3);
  assert.equal(methods.find(m=>m.name==='Reset').header,'Widget.h');
  assert.equal(methods.find(m=>m.name==='Original').status,'preserved');
  assert.ok(methods.find(m=>m.name==='Inline').stub);
}finally{fs.rmSync(root,{recursive:true,force:true})}
const [src,out]=process.argv.slice(2);
if(out){
  const {files,methods,decls}=scan(src);
  const rows=fs.readFileSync(path.join(out,'index.tsv'),'utf8').trimEnd().split('\n').slice(1).map(l=>l.split('\t'));
  const touched=new Set();
  let n=0;
  for(const [name,mode,file,line,original,wrapper,target,complete,evidence] of rows){
    if(!line)continue;
    assert.ok(decls.has(name));
    assert.ok(methods.some(m=>m.type===name && m.file===file && m.line===Number(original) && m.stub));
    const data=JSON.parse(fs.readFileSync(path.join(out,evidence),'utf8'));
    assert.equal(data.entry,target||wrapper);
    assert.equal(String(data.complete),complete);
    const lines=fs.readFileSync(path.join(out,file),'utf8').split('\n');
    assert.ok(lines[Number(line)].includes('// PK | '+mode+' | '+wrapper),name);
    touched.add(file);n++;
  }
  for(const [file,text] of files){
    const content=fs.readFileSync(path.join(out,file),'utf8');
    if(!touched.has(file))assert.equal(content,text);
    else assert.equal(content.match(/^#if 0\r?$/gm)?.length,content.match(/^#else\r?$/gm)?.length);
  }
  console.log('Checked',files.size,'files and',n,'evidence links');
}
console.log('PASS UHT export');
