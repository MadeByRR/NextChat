export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
export const MAX_ATTACHMENTS = 5;
const MIMES = Object.freeze({
 pdf:"application/pdf", doc:"application/msword", docx:"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
 odt:"application/vnd.oasis.opendocument.text", rtf:"application/rtf",
 xls:"application/vnd.ms-excel", xlsx:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
 ppt:"application/vnd.ms-powerpoint", pptx:"application/vnd.openxmlformats-officedocument.presentationml.presentation",
 csv:"text/csv", tsv:"text/tsv", txt:"text/plain", md:"text/markdown", markdown:"text/markdown",
 json:"application/json", jsonc:"text/plain", xml:"text/xml", html:"text/html", htm:"text/html", css:"text/css",
 js:"application/javascript", mjs:"application/javascript", ts:"application/typescript", tsx:"text/tsx", jsx:"text/jsx",
 py:"text/x-python", sql:"text/x-sql", yaml:"text/x-yaml", yml:"text/x-yaml", toml:"text/x-toml",
 log:"text/plain", conf:"text/plain", ini:"text/x-ini", c:"text/x-c", cpp:"text/x-c++", h:"text/x-c",
 swift:"text/x-swift", java:"text/x-java", kt:"text/x-kotlin", go:"text/x-go", rs:"text/x-rust", php:"text/x-php", rb:"text/x-ruby", sh:"text/x-sh",
 png:"image/png", jpg:"image/jpeg", jpeg:"image/jpeg", webp:"image/webp",
});
export const ATTACH_ACCEPT=Object.keys(MIMES).map(ext=>"."+ext).join(",");
export function attachmentName(value){
 if(typeof value!=="string")throw new Error("Nieprawidłowa nazwa pliku.");
 const basename=value.split(/[\\/]/).pop()||"";
 const clean=basename.normalize("NFC").replace(/[^\p{L}\p{N}._ -]/gu,"_").replace(/^\.+/,"").trim();
 const ext=clean.split(".").pop()?.toLowerCase();
 if(!clean||!ext||!clean.includes(".")||!Object.hasOwn(MIMES,ext))throw new Error("Nieobsługiwany format pliku.");
 // Keep a valid extension even for very long file names.
 const name=clean.slice(0,clean.length-ext.length-1).slice(0,105)+"."+ext;
 return {name,mime:MIMES[ext],ext};
}
export function validateAttachment(name, bytes){
 const info=attachmentName(name),b=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);
 if(!b.length||b.length>MAX_ATTACHMENT_BYTES)throw new Error("Plik jest pusty lub przekracza 10 MB.");
 const sig=(offset,str)=>Array.from(str).every((c,i)=>b[offset+i]===c.charCodeAt(0));
 const ok=info.ext==="pdf"?sig(0,"%PDF-"):
 info.ext==="png"?b[0]===137&&sig(1,"PNG")&&b[4]===13&&b[5]===10&&b[6]===26&&b[7]===10:
 ["jpg","jpeg"].includes(info.ext)?b[0]===255&&b[1]===216&&b[2]===255:
 info.ext==="webp"?sig(0,"RIFF")&&sig(8,"WEBP"):
 ["docx","xlsx","pptx","odt"].includes(info.ext)?b[0]===80&&b[1]===75:true;
 if(!ok)throw new Error("Zawartość pliku nie odpowiada jego formatowi.");
 return info;
}
function encodeBytes(bytes){
 let text="";
 for(let i=0;i<bytes.length;i+=8192)text+=String.fromCharCode(...bytes.subarray(i,i+8192));
 return btoa(text);
}
export function attachmentPart(name,bytes){
 const b=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes),info=validateAttachment(name,b);
 const uri="data:"+info.mime+";base64,"+encodeBytes(b);
 if(info.mime.startsWith("image/"))return {type:"input_image",image_url:uri,detail:"auto"};
 return {type:"input_file",filename:info.name,file_data:uri,...(info.ext==="pdf"?{detail:"auto"}:{})};
}
export function decodeAttachments(values){
 if(values==null)return [];
 if(!Array.isArray(values)||values.length>MAX_ATTACHMENTS)throw new Error("Maksymalnie 5 załączników.");
 let total=0;
 return values.map(v=>{
  if(!v||typeof v.name!=="string"||typeof v.data!=="string"||v.data.length>Math.ceil(MAX_ATTACHMENT_BYTES*4/3)+4||! /^[A-Za-z0-9+/]+={0,2}$/.test(v.data)||v.data.length%4!==0)throw new Error("Nieprawidłowy załącznik.");
  const length=v.data.length*3/4-(v.data.endsWith("==")?2:v.data.endsWith("=")?1:0);
  total+=length;if(total>MAX_ATTACHMENT_BYTES)throw new Error("Załączniki przekraczają łącznie 10 MB.");
  const bytes=Uint8Array.from(atob(v.data),c=>c.charCodeAt(0));
  return attachmentPart(v.name,bytes);
 });
}
export async function boundedRequestBytes(req,limit){
 if(!req.body||Number(req.headers.get("content-length")||0)>limit)throw new Error("Plik lub żądanie przekracza limit.");
 const reader=req.body.getReader(),chunks=[];let total=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit){await reader.cancel();throw new Error("Plik lub żądanie przekracza limit.");}chunks.push(value);}}
 finally{reader.releaseLock()}
 const bytes=new Uint8Array(total);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.byteLength;}return bytes;
}
