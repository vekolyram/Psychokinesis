import {join} from 'node:path';
import fs from 'node:fs';
export {client} from '../plugins/client.mjs';
export function fixture(dir){
  const buf=Buffer.alloc(0x2400);
  const u16=(i,v)=>buf.writeUInt16LE(v,i),u32=(i,v)=>buf.writeUInt32LE(v,i);
  buf.write('MZ');u32(60,128);buf.write('PE\0\0',128);
  u16(132,0x8664);u16(134,2);u16(148,240);u16(150,34);
  const p=152;
  u16(p,0x20b);u32(p+16,4096);buf.writeBigUInt64LE(0x140000000n,p+24);
  u32(p+32,4096);u32(p+36,512);u32(p+56,0x5000);u32(p+60,512);u32(p+108,16);
  function section(i,name,va,raw,size,virt,flags){
    const s=p+240+i*40;
    buf.write(name,s);u32(s+8,virt);u32(s+12,va);u32(s+16,size);u32(s+20,raw);u32(s+36,flags);
  }
  section(0,'.text',4096,512,8192,8192,0x60000020);
  section(1,'.data',12288,8704,512,4096,0xc0000040);
  // cmp [rcx],0; jne subtract; add [rcx+4],edx; ret; sub [rcx+4],edx; ret
  buf.write('8339007504015104c3295104c3',512,'hex');
  buf.write('488b05f91e0000e8f4feffffc3',768,'hex');
  buf.write('ebfe',800,'hex');
  buf.write('015104015104c3',832,'hex');
  buf.write('0f05',864,'hex');
  buf.write('4889c8c3',512+4095,'hex');
  buf.write('48',512+8191,'hex');
  const path=join(dir,'guest.exe');
  fs.writeFileSync(path,buf);
  return path;
}
