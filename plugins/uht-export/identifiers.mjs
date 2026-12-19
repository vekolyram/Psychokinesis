// Visit native identifiers in code, skipping comments and quoted literals.
export function rewriteNativeIds(text,lookup){
  return text.replace(/\/\/[^\n]*|\/\*[^]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\bsub_([a-f\d]+)\b/gi,
    (token,addr)=>addr?lookup('0x'+addr.toLowerCase())??token:token);
}
