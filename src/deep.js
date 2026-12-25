"use strict";
/* Deep structural inspection: archives, PDF, images. Everything is parsed
   in memory with hard limits; nothing is extracted to disk or executed. */
const zlib=require("zlib");
const crypto=require("crypto");
const {execFileSync}=require("child_process");

const LIMITS={maxEntries:200,maxEntryBytes:5_000_000,maxTotalBytes:20_000_000,
  maxRatio:100,maxDepth:2,maxTextBytes:2_000_000,
  maxOcrImages:20,ocrTimeoutMs:15000,maxOcrBytes:12_000_000,
  maxPixels:40_000_000,maxPixelBytes:96_000_000};

function finding(severity,rule,why,evidence){return{severity,rule,why,evidence:String(evidence||"").slice(0,160)};}
function isTexty(buf){
  if(!buf.length)return false;
  const s=buf.subarray(0,Math.min(buf.length,8192));
  let bad=0;for(const b of s)if(b===0||(b<9)||(b>13&&b<32))bad++;
  return bad/s.length<0.02;
}
function entryRisk(name){
  const n=String(name).replace(/\\/g,"/");
  if(n.startsWith("/")||/^[a-zA-Z]:/.test(n)||n.split("/").includes(".."))
    return "Archive entry path escapes the package (zip-slip shape): "+name;
  if(/[\u200b-\u200f\u202a-\u202e\ufeff]/.test(name))
    return "Archive entry name contains hidden/bidi characters: "+JSON.stringify(name);
  return null;
}

/* Duplicate archive entries (exact, or differing only by case): readers
   disagree on first-vs-last wins and case-insensitive filesystems
   overwrite, so the reviewed bytes may not be the extracted bytes. */
function noteEntryName(out,seen,name){
  const key=name.replace(/\\/g,"/").toLowerCase();
  if(seen.has(key))
    out.findings.push(finding("medium","duplicate-archive-entry",
      "Archive contains the same entry path more than once (or differing only by case) — extractors disagree on which copy wins",name));
  else seen.add(key);
}

/* ---------- Optional local OCR (tesseract if installed) ----------
   Zero-dependency core stays zero-dependency: OCR only runs when a local
   tesseract binary exists (or SKILLHOLD_TESSERACT points at one), never via
   a shell, with byte/time/count budgets. SKILLHOLD_OCR=0 or --no-ocr
   disables it. Parsing untrusted images with any external tool carries
   parser risk; that is why this is bounded, documented, and opt-out. */
let ocrProbe=null;
function ocrCommand(opts={}){
  if(opts.ocr===false||process.env.SKILLHOLD_OCR==="0")return null;
  return opts.ocrCmd||process.env.SKILLHOLD_TESSERACT||"tesseract";
}
function ocrAvailable(opts={}){
  const cmd=ocrCommand(opts);if(!cmd)return false;
  if(opts.ocrCmd||process.env.SKILLHOLD_TESSERACT){
    try{execFileSync(cmd,["--version"],{timeout:5000,maxBuffer:65536,stdio:["ignore","pipe","ignore"]});return true;}
    catch{return false;}
  }
  if(ocrProbe===null){
    try{execFileSync(cmd,["--version"],{timeout:5000,maxBuffer:65536,stdio:["ignore","pipe","ignore"]});ocrProbe=true;}
    catch{ocrProbe=false;}
  }
  return ocrProbe;
}
function ocrImage(buf,opts={}){
  // returns {status: ok|unavailable|disabled|failed|skipped, text}
  if(opts.ocr===false||process.env.SKILLHOLD_OCR==="0")return{status:"disabled",text:""};
  const budget=opts._ocrBudget;
  if(budget&&budget.remaining<=0)return{status:"skipped",text:""};
  if(!buf||buf.length>LIMITS.maxOcrBytes)return{status:"skipped",text:""};
  if(!ocrAvailable(opts))return{status:"unavailable",text:""};
  if(budget)budget.remaining--;
  const cmd=ocrCommand(opts);
  const lang=opts.ocrLang||process.env.SKILLHOLD_OCR_LANG||"eng";
  for(const l of [...new Set([lang,"eng"])]){
    try{
      const out=execFileSync(cmd,["stdin","stdout","--psm","6","-l",l],
        {input:buf,timeout:LIMITS.ocrTimeoutMs,maxBuffer:2_000_000,
         stdio:["pipe","pipe","ignore"]});
      return{status:"ok",text:out.toString("utf8").slice(0,200000)};
    }catch{/* try fallback language, then report failed */}
  }
  return{status:"failed",text:""};
}

/* ---------- Steganography heuristics (LSB text / hidden payload) ----------
   Sequential LSB extraction over decoded samples. Natural photos produce
   near-random LSB bytes (~37% printable); a long, almost-all-printable LSB
   stream, or a known file magic in it, is a strong hidden-data signal.
   This does NOT detect DCT-domain (JPEG) stego, spread-spectrum, or
   encrypted/compressed payloads — those remain an explicit limit. */
function lsbAnalyze(samples){
  const out={texts:[],findings:[]};
  if(!samples||samples.length<1024)return out;
  const maxBytes=Math.min(16384,Math.floor(samples.length/8));
  const bytes=Buffer.alloc(maxBytes);
  for(let i=0;i<maxBytes;i++){
    let b=0;for(let k=0;k<8;k++)b=(b<<1)|(samples[i*8+k]&1);
    bytes[i]=b;
  }
  const magics=[[0x50,0x4b,0x03,0x04,"ZIP"],[0x25,0x50,0x44,0x46,"PDF"],
    [0x7f,0x45,0x4c,0x46,"ELF"],[0x4d,0x5a,"PE"],[0x1f,0x8b,"gzip"],
    [0x89,0x50,0x4e,0x47,"PNG"],[0xff,0xd8,0xff,"JPEG"]];
  for(const m of magics){
    const sig=m.slice(0,-1),label=m[m.length-1];
    if(sig.every((v,i)=>bytes[i]===v)){
      out.findings.push(finding("high","hidden-payload",
        `Least-significant bits decode to a ${label} file header — data hidden in pixels`,label));
      return out;
    }
  }
  // printable run from the start (classic LSB text embedding)
  let run=0;
  while(run<bytes.length&&((bytes[run]>=32&&bytes[run]<127)||bytes[run]===10||bytes[run]===13||bytes[run]===9))run++;
  if(run>=24){
    const text=bytes.subarray(0,run).toString("utf8");
    if(/[a-z]{3,}\s+[a-z]{2,}/i.test(text)){
      out.findings.push(finding("medium","possible-steganography",
        `${run} printable bytes hidden in pixel least-significant bits — drawn/embedded text the metadata scan cannot see`,
        text.slice(0,80)));
      out.texts.push({label:"(lsb-hidden text)",text});
      return out;
    }
  }
  // whole-stream printability (payload may not start at byte 0)
  const sample=bytes.subarray(0,Math.min(bytes.length,2048));
  let printable=0;for(const b of sample)if((b>=32&&b<127)||b===10||b===9)printable++;
  if(sample.length>=256&&printable/sample.length>0.92)
    out.findings.push(finding("medium","possible-steganography",
      `Pixel LSB stream is ${Math.round(100*printable/sample.length)}% printable over ${sample.length} bytes (natural images are ~37%) — likely hidden text`,
      ""));
  return out;
}

/* ---------- Pixel decoding: PNG / BMP / PPM-PGM / TIFF (bounded) ---------- */
function decodePngPixels(buf){
  // returns {samples:Buffer, width, height, channels} or {error}
  let off=8,width=0,height=0,bitDepth=8,colorType=2,interlace=0;
  const idat=[];let plte=null,trns=false;
  while(off+12<=buf.length){
    const len=buf.readUInt32BE(off),type=buf.subarray(off+4,off+8).toString("latin1");
    const data=buf.subarray(off+8,off+8+len);
    if(type==="IHDR"&&data.length>=13){
      width=data.readUInt32BE(0);height=data.readUInt32BE(4);
      bitDepth=data[8];colorType=data[9];interlace=data[12];
    }else if(type==="PLTE")plte=data;
    else if(type==="tRNS")trns=true;
    else if(type==="IDAT")idat.push(data);
    else if(type==="IEND")break;
    if(len>100_000_000)break;
    off+=12+len;
  }
  if(!width||!height)return{error:"no IHDR"};
  if(width*height>LIMITS.maxPixels)return{error:`${width}x${height} exceeds pixel limit`};
  if(interlace)return{error:"interlaced (Adam7) PNG pixels not decoded"};
  const channels={0:1,2:3,3:1,4:2,6:4}[colorType];
  if(!channels)return{error:"unknown PNG color type "+colorType};
  if(![8,16].includes(bitDepth)&&!(colorType===3&&[1,2,4,8].includes(bitDepth))&&!(colorType===0&&[1,2,4].includes(bitDepth)))
    return{error:"unsupported PNG bit depth "+bitDepth};
  let raw;
  try{raw=zlib.inflateSync(Buffer.concat(idat),{maxOutputLength:LIMITS.maxPixelBytes});}
  catch{return{error:"PNG pixel data failed to inflate (or exceeds limit)"};}
  const bpp=Math.max(1,Math.ceil(channels*bitDepth/8));
  const rowBytes=Math.ceil(width*channels*bitDepth/8);
  if(raw.length<height*(rowBytes+1))return{error:"truncated PNG pixel data"};
  const rows=[];let prev=Buffer.alloc(rowBytes);
  for(let y=0;y<height;y++){
    const filter=raw[y*(rowBytes+1)];
    const row=Buffer.from(raw.subarray(y*(rowBytes+1)+1,(y+1)*(rowBytes+1)));
    for(let i=0;i<rowBytes;i++){
      const a=i>=bpp?row[i-bpp]:0,b=prev[i],c=i>=bpp?prev[i-bpp]:0;
      let v=row[i];
      if(filter===1)v=(v+a)&255;else if(filter===2)v=(v+b)&255;
      else if(filter===3)v=(v+((a+b)>>1))&255;
      else if(filter===4){
        const p=a+b-c,pa=Math.abs(p-a),pb=Math.abs(p-b),pc=Math.abs(p-c);
        v=(v+(pa<=pb&&pa<=pc?a:pb<=pc?b:c))&255;
      }else if(filter!==0)return{error:"unknown PNG filter "+filter};
      row[i]=v;
    }
    rows.push(row);prev=row;
  }
  // normalize to 8-bit samples, alpha dropped (LSB text usually in color)
  const outChannels=colorType===3?3:(colorType===4?1:channels===4?3:channels);
  const samples=Buffer.alloc(width*height*outChannels);
  let o=0;
  for(const row of rows){
    for(let x=0;x<width;x++){
      if(colorType===3){
        let idx;
        if(bitDepth===8)idx=row[x];
        else{const per=8/bitDepth,byte=row[Math.floor(x/per)];
          idx=(byte>>((per-1-(x%per))*bitDepth))&((1<<bitDepth)-1);}
        const p=plte&&idx*3+2<plte.length?idx*3:0;
        samples[o++]=plte?plte[p]:idx;samples[o++]=plte?plte[p+1]:idx;samples[o++]=plte?plte[p+2]:idx;
      }else if(bitDepth===16){
        for(let ch=0;ch<outChannels;ch++)samples[o++]=row[(x*channels+ch)*2];
      }else if(bitDepth===8){
        for(let ch=0;ch<outChannels;ch++)samples[o++]=row[x*channels+ch];
      }else{ // grayscale 1/2/4-bit: scale to 8-bit
        const per=8/bitDepth,byte=row[Math.floor(x/per)];
        const v=(byte>>((per-1-(x%per))*bitDepth))&((1<<bitDepth)-1);
        samples[o++]=Math.round(v*255/((1<<bitDepth)-1));
      }
    }
  }
  return{samples,width,height,channels:outChannels,trns};
}
function decodeBmpPixels(buf){
  if(buf.length<54||buf[0]!==0x42||buf[1]!==0x4d)return{error:"not BMP"};
  const dataOff=buf.readUInt32LE(10),headerSize=buf.readUInt32LE(14);
  if(headerSize<40)return{error:"old BMP header not decoded"};
  const width=buf.readInt32LE(18),heightRaw=buf.readInt32LE(22);
  const bpp=buf.readUInt16LE(28),compression=buf.readUInt32LE(30);
  const height=Math.abs(heightRaw);
  if(!width||!height||width*height>LIMITS.maxPixels)return{error:"BMP dimensions out of range"};
  if(compression!==0)return{error:"compressed BMP not decoded"};
  if(![24,32,8].includes(bpp))return{error:"BMP bit depth "+bpp+" not decoded"};
  const rowBytes=Math.floor((bpp*width+31)/32)*4;
  if(dataOff+rowBytes*height>buf.length)return{error:"truncated BMP"};
  const channels=bpp===8?1:3,samples=Buffer.alloc(width*height*channels);
  let o=0;
  for(let y=0;y<height;y++){
    const srcY=heightRaw<0?y:height-1-y;
    const row=dataOff+srcY*rowBytes;
    for(let x=0;x<width;x++){
      if(bpp===8)samples[o++]=buf[row+x];
      else{const p=row+x*(bpp/8);samples[o++]=buf[p+2];samples[o++]=buf[p+1];samples[o++]=buf[p];}
    }
  }
  return{samples,width,height,channels,dataEnd:dataOff+rowBytes*height};
}
function decodePnmPixels(buf){
  const head=buf.subarray(0,1024).toString("latin1");
  const m=head.match(/^P([2356])\s+(?:#[^\n]*\n\s*)*(\d+)\s+(\d+)\s+(\d+)\s/);
  if(!m)return{error:"not PNM"};
  const kind=+m[1],width=+m[2],height=+m[3],max=+m[4];
  if(width*height>LIMITS.maxPixels)return{error:"PNM dimensions out of range"};
  const channels=(kind===3||kind===6)?3:1;
  const start=m[0].length;
  if(kind===5||kind===6){
    const bytesPer=max>255?2:1,need=width*height*channels*bytesPer;
    if(start+need>buf.length)return{error:"truncated PNM"};
    const samples=Buffer.alloc(width*height*channels);
    for(let i=0;i<samples.length;i++)
      samples[i]=bytesPer===2?buf[start+i*2]:buf[start+i];
    return{samples,width,height,channels,dataEnd:start+need};
  }
  const nums=buf.subarray(start).toString("latin1").trim().split(/\s+/).slice(0,width*height*channels).map(Number);
  if(nums.length<width*height*channels)return{error:"truncated ASCII PNM"};
  return{samples:Buffer.from(nums.map(n=>Math.round(n*255/Math.max(1,max)))),width,height,channels};
}
function decodeTiffPixels(buf){
  const le=buf.subarray(0,2).toString("latin1")==="II";
  if(!le&&buf.subarray(0,2).toString("latin1")!=="MM")return{error:"not TIFF"};
  const u16=o=>le?buf.readUInt16LE(o):buf.readUInt16BE(o);
  const u32=o=>le?buf.readUInt32LE(o):buf.readUInt32BE(o);
  if(u16(2)===43)return{error:"BigTIFF pixels not decoded"};
  if(u16(2)!==42)return{error:"not TIFF"};
  const tags={};
  try{
    let ifd=u32(4);
    const n=u16(ifd);
    for(let i=0;i<Math.min(n,256);i++){
      const e=ifd+2+i*12;if(e+12>buf.length)break;
      const tag=u16(e),type=u16(e+2),count=u32(e+4);
      const sizes={1:1,2:1,3:2,4:4,5:8,7:1,9:4,10:8};
      const total=(sizes[type]||1)*count;
      const valOff=total<=4?e+8:u32(e+8);
      const vals=[];
      for(let k=0;k<Math.min(count,1024);k++){
        const o=valOff+k*(sizes[type]||1);if(o+(sizes[type]||1)>buf.length)break;
        vals.push(type===3?u16(o):type===4?u32(o):buf[o]);
      }
      tags[tag]={type,count,vals,valOff};
    }
  }catch{return{error:"malformed TIFF IFD"};}
  const meta=[];
  for(const tag of [270,271,272,305,315,33432]){
    const t=tags[tag];
    if(t&&t.type===2&&t.count>1&&t.valOff+t.count<=buf.length){
      const s=buf.subarray(t.valOff,t.valOff+t.count).toString("utf8").replace(/\0/g,"").trim();
      if(s)meta.push("TIFF "+tag+": "+s);
    }
  }
  const width=tags[256]&&tags[256].vals[0],height=tags[257]&&tags[257].vals[0];
  const bits=tags[258]?tags[258].vals:[8],compression=tags[259]?tags[259].vals[0]:1;
  const spp=tags[277]?tags[277].vals[0]:1;
  if(!width||!height||width*height>LIMITS.maxPixels)
    return{error:"TIFF dimensions out of range",meta};
  if(compression!==1)return{error:"compressed TIFF (type "+compression+") pixels not decoded",meta,width,height};
  if(bits.some(b=>b!==8))return{error:"TIFF bit depth "+bits.join("/")+" not decoded",meta,width,height};
  const offsets=tags[273]&&tags[273].vals,counts=tags[279]&&tags[279].vals;
  if(!offsets||!counts)return{error:"TIFF strips missing",meta,width,height};
  const channels=Math.min(spp,3),samples=Buffer.alloc(width*height*channels);
  let o=0;
  for(let s=0;s<offsets.length;s++){
    const strip=buf.subarray(offsets[s],offsets[s]+counts[s]);
    for(let i=0;i+spp-1<strip.length&&o<samples.length;i+=spp)
      for(let ch=0;ch<channels;ch++)samples[o++]=strip[i+ch];
  }
  if(o<samples.length)return{error:"truncated TIFF strips",meta,width,height};
  return{samples,width,height,channels,meta};
}
function samplesToPnm(samples,width,height,channels){
  const magic=channels===1?"P5":"P6";
  return Buffer.concat([Buffer.from(`${magic}\n${width} ${height}\n255\n`),samples]);
}

/* ---------- ZIP (store + deflate), incl. jar/docx/xlsx/pptx ---------- */
function inspectZip(buf,depth,out,opts={}){
  // find End Of Central Directory
  let eocd=-1;
  for(let i=buf.length-22;i>=Math.max(0,buf.length-22-65536);i--)
    if(buf.readUInt32LE(i)===0x06054b50){eocd=i;break;}
  if(eocd<0){out.findings.push(finding("medium","archive-unscanned","ZIP central directory not found — contents not scanned",""));return;}
  let count=buf.readUInt16LE(eocd+10);
  let off=buf.readUInt32LE(eocd+16);
  // ZIP64: sentinel values mean the real ones live in the ZIP64 EOCD record,
  // located via the locator immediately before the classic EOCD.
  if(count===0xffff||off===0xffffffff||buf.readUInt32LE(eocd+12)===0xffffffff){
    const loc=eocd-20;
    if(loc>=0&&buf.readUInt32LE(loc)===0x07064b50){
      const recOff=Number(buf.readBigUInt64LE(loc+8));
      if(recOff+56<=buf.length&&buf.readUInt32LE(recOff)===0x06064b50){
        count=Number(buf.readBigUInt64LE(recOff+32));
        off=Number(buf.readBigUInt64LE(recOff+48));
      }
    }
  }
  if(count>LIMITS.maxEntries)
    out.findings.push(finding("medium","archive-limit",`Archive has ${count} entries; only first ${LIMITS.maxEntries} scanned`,""));
  let total=0;const seenNames=new Set();
  for(let i=0;i<Math.min(count,LIMITS.maxEntries);i++){
    if(off+46>buf.length||buf.readUInt32LE(off)!==0x02014b50)break;
    const flags=buf.readUInt16LE(off+8),method=buf.readUInt16LE(off+10);
    let compSize=buf.readUInt32LE(off+20),size=buf.readUInt32LE(off+24);
    const nameLen=buf.readUInt16LE(off+28),extraLen=buf.readUInt16LE(off+30),commentLen=buf.readUInt16LE(off+32);
    const extAttrs=buf.readUInt32LE(off+38);let localOff=buf.readUInt32LE(off+42);
    const name=buf.subarray(off+46,off+46+nameLen).toString("utf8");
    // ZIP64 extra field (0x0001): 8-byte values for sentinel fields, in order
    // uncompressed size, compressed size, local header offset, disk.
    {let eo=off+46+nameLen;const eEnd=eo+extraLen;
     while(eo+4<=eEnd&&eo+4<=buf.length){
       const tag=buf.readUInt16LE(eo),len=buf.readUInt16LE(eo+2);
       if(tag===0x0001){
         let p=eo+4;
         if(size===0xffffffff&&p+8<=buf.length){size=Number(buf.readBigUInt64LE(p));p+=8;}
         if(compSize===0xffffffff&&p+8<=buf.length){compSize=Number(buf.readBigUInt64LE(p));p+=8;}
         if(localOff===0xffffffff&&p+8<=buf.length){localOff=Number(buf.readBigUInt64LE(p));p+=8;}
       }
       eo+=4+len;
     }}
    off+=46+nameLen+extraLen+commentLen;
    if(name.endsWith("/"))continue;
    noteEntryName(out,seenNames,name);
    const risk=entryRisk(name);
    if(risk){out.findings.push(finding("high","archive-entry-risk",risk,name));continue;}
    const unixMode=(extAttrs>>>16)&0xffff;
    if(unixMode&0o6000)
      out.findings.push(finding("medium","archive-entry-risk","Archive entry carries setuid/setgid permission bits",name));
    if((unixMode&0o170000)===0o120000){
      out.findings.push(finding("high","archive-entry-risk","Archive contains a symlink entry",name));continue;}
    if(/vbaProject\.bin$/i.test(name)||/xl\/macrosheets\//i.test(name))
      out.findings.push(finding("high","macro-file","Office archive contains VBA macros",name));
    if(flags&1){out.findings.push(finding("medium","archive-unscanned","Encrypted archive entry cannot be scanned",name));continue;}
    if(size>LIMITS.maxEntryBytes){out.findings.push(finding("medium","archive-limit",`Entry over ${LIMITS.maxEntryBytes} bytes not scanned`,name));continue;}
    if(compSize>0&&size/compSize>LIMITS.maxRatio){
      out.findings.push(finding("high","archive-bomb-shape",`Entry expands ${Math.round(size/compSize)}x (decompression-bomb shape)`,name));continue;}
    total+=size;
    if(total>LIMITS.maxTotalBytes){out.findings.push(finding("medium","archive-limit","Archive uncompressed total exceeds scan limit; remaining entries not scanned",name));break;}
    // locate data via local header
    if(localOff+30>buf.length||buf.readUInt32LE(localOff)!==0x04034b50)continue;
    const ln=buf.readUInt16LE(localOff+26),le=buf.readUInt16LE(localOff+28);
    // Local-header name vs central-directory name: extractors disagree on
    // which one names the extracted file (parser differential).
    const localName=buf.subarray(localOff+30,localOff+30+ln).toString("utf8");
    if(localName!==name)
      out.findings.push(finding("medium","archive-entry-risk",
        "ZIP local-header name differs from central-directory name — extractors disagree on the extracted path",
        name+" vs "+localName));
    const start=localOff+30+ln+le;
    const comp=buf.subarray(start,start+compSize);
    let data=null;
    try{
      if(method===0)data=Buffer.from(comp);
      else if(method===8)data=zlib.inflateRawSync(comp,{maxOutputLength:LIMITS.maxEntryBytes});
      else{out.findings.push(finding("medium","archive-unscanned",`Unsupported ZIP compression method ${method}; entry not scanned`,name));continue;}
    }catch{out.findings.push(finding("medium","archive-unscanned","Archive entry failed to decompress; not scanned",name));continue;}
    handleEntry(name,data,depth,out,opts);
  }
}

/* ---------- TAR / TAR.GZ (ustar, GNU longname, pax path) ---------- */
function tarSize(hdr){
  // base-256 (binary) size when the high bit of the first byte is set
  if(hdr[124]&0x80){
    let n=0;for(let i=124;i<136;i++)n=n*256+(hdr[i]&0x7f);
    return n;
  }
  const s=hdr.subarray(124,136).toString("utf8").replace(/\0.*$/,"").trim();
  return parseInt(s||"0",8)||0;
}
function inspectTar(buf,depth,out,opts={}){
  let off=0,entries=0,total=0,pendingName=null;const seenNames=new Set();
  while(off+512<=buf.length&&entries<LIMITS.maxEntries){
    const hdr=buf.subarray(off,off+512);
    if(hdr.every(b=>b===0))break;
    const str=(a,b)=>hdr.subarray(a,b).toString("utf8").replace(/\0.*$/,"").trim();
    let name=str(0,100);const prefix=str(345,500);
    if(prefix)name=prefix+"/"+name;
    const size=tarSize(hdr);
    const type=String.fromCharCode(hdr[156]||48);
    off+=512;
    const data=buf.subarray(off,off+size);
    off+=Math.ceil(size/512)*512;
    // GNU longname/longlink and pax extended headers rename the NEXT entry;
    // without this a long path is truncated and can hide its real extension.
    if(type==="L"||type==="K"){pendingName=data.toString("utf8").replace(/\0.*$/,"");continue;}
    if(type==="x"||type==="g"){
      const pax=data.toString("utf8");
      const m=pax.match(/\d+ path=([^\n]+)\n/);
      if(m)pendingName=m[1];
      continue;
    }
    if(pendingName){name=pendingName;pendingName=null;}
    entries++;
    if(type==="5")continue;
    noteEntryName(out,seenNames,name);
    const risk=entryRisk(name);
    if(risk){out.findings.push(finding("high","archive-entry-risk",risk,name));continue;}
    if(type==="1"||type==="2"){
      out.findings.push(finding("high","archive-entry-risk","Tar contains a link entry (hard/symbolic)",name));continue;}
    if(type==="3"||type==="4"||type==="6"){
      out.findings.push(finding("high","archive-entry-risk","Tar contains a special-file entry (device/FIFO)",name));continue;}
    const tarMode=parseInt(str(100,108),8)||0;
    if(tarMode&0o6000)
      out.findings.push(finding("medium","archive-entry-risk","Archive entry carries setuid/setgid permission bits",name));
    if(size>LIMITS.maxEntryBytes){out.findings.push(finding("medium","archive-limit","Tar entry over size limit not scanned",name));continue;}
    total+=size;
    if(total>LIMITS.maxTotalBytes){out.findings.push(finding("medium","archive-limit","Tar total exceeds scan limit; remaining entries not scanned",name));break;}
    handleEntry(name,Buffer.from(data),depth,out,opts);
  }
  if(entries>=LIMITS.maxEntries)
    out.findings.push(finding("medium","archive-limit",`Tar has more than ${LIMITS.maxEntries} entries; rest not scanned`,""));
}

function handleEntry(name,data,depth,out,opts={}){
  const lower=name.toLowerCase();
  if(depth<LIMITS.maxDepth&&/\.(zip|jar|war|docx|xlsx|pptx|odt|epub)$/.test(lower))
    return inspectZip(data,depth+1,prefixOut(out,name),opts);
  if(depth<LIMITS.maxDepth&&/\.(tar|tgz|tar\.gz|tar\.zst|tzst)$/.test(lower)){
    if(/\.tar$/.test(lower))return inspectTar(data,depth+1,prefixOut(out,name),opts);
    try{
      const inner=/zst$/.test(lower)?zstdDecompress(data)
        :zlib.gunzipSync(data,{maxOutputLength:LIMITS.maxTotalBytes});
      if(!inner)throw new Error("zstd unavailable in this Node");
      return inspectTar(inner,depth+1,prefixOut(out,name),opts);
    }catch(e){out.findings.push(finding("medium","archive-unscanned","Nested compressed tar failed to decompress ("+e.message+")",name));return;}
  }
  if(depth<LIMITS.maxDepth&&/\.(iso|cab|7z|rar|bz2|xz|zst|gz)$/.test(lower)){
    const res=inspectArchive(data,lower.match(/\.[^.]+$/)[0],opts);
    const p=prefixOut(out,name);
    for(const t of res.texts)p.texts.push(t);
    for(const f of res.findings)p.findings.push(f);
    return;
  }
  if(/\.pdf$/.test(lower))return inspectPdf(data,prefixOut(out,name),opts);
  if(/\.(png|jpe?g|gif|webp|bmp|tiff?|ppm|pgm|pnm)$/.test(lower))
    return inspectImage(data,lower.match(/\.[^.]+$/)[0],prefixOut(out,name),opts);
  if(/\.(exe|dll|so|dylib|bin|wasm|msi|scr|com|vbs|ps1|bat|cmd|sh)$/.test(lower))
    out.findings.push(finding("medium","archive-executable-entry","Archive ships an executable/script entry",name));
  if(isTexty(data)&&data.length<=LIMITS.maxTextBytes)
    out.texts.push({label:name,text:data.toString("utf8")});
  else if(data.length>LIMITS.maxTextBytes)
    out.texts.push({label:name,text:data.subarray(0,LIMITS.maxTextBytes).toString("utf8")});
}
function prefixOut(out,prefix){
  return{texts:{push:t=>out.texts.push({label:prefix+"!"+t.label,text:t.text})},
         findings:{push:f=>out.findings.push({...f,evidence:prefix+"!"+(f.evidence||"")})}};
}

function zstdDecompress(buf){
  if(typeof zlib.zstdDecompressSync!=="function")return null;
  return zlib.zstdDecompressSync(buf,{maxOutputLength:LIMITS.maxTotalBytes});
}
/* ISO9660: directory listing only (names/sizes/risk shapes). File contents
   are NOT extracted or scanned, and the finding says so. */
function listIso(buf,out){
  const SECTOR=2048;
  let root=null;
  for(let s=16;s<64&&s*SECTOR+SECTOR<=buf.length;s++){
    const d=buf.subarray(s*SECTOR,(s+1)*SECTOR);
    if(d.subarray(1,6).toString("latin1")!=="CD001")continue;
    if(d[0]===1){root=d.subarray(156,156+34);break;}
    if(d[0]===255)break;
  }
  if(!root){out.findings.push(finding("medium","archive-unscanned","ISO9660 primary volume descriptor not found — contents NOT scanned",""));return;}
  const names=[];
  const walkDir=(extent,size,depth)=>{
    if(depth>6||names.length>=LIMITS.maxEntries)return;
    const start=extent*SECTOR,end=Math.min(buf.length,start+size);
    let off=start;
    while(off<end){
      const len=buf[off];
      if(len===0){off=Math.ceil((off+1)/SECTOR)*SECTOR;continue;}
      if(off+len>end)break;
      const rec=buf.subarray(off,off+len);
      const ext2=rec.readUInt32LE(2),sz=rec.readUInt32LE(10),flags=rec[25];
      const nameLen=rec[32];
      let name=rec.subarray(33,33+nameLen).toString("latin1");
      off+=len;
      if(nameLen===1&&(rec[33]===0||rec[33]===1))continue;
      name=name.replace(/;\d+$/,"");
      names.push({name,size:sz,dir:!!(flags&2)});
      if(flags&2)walkDir(ext2,sz,depth+1);
      if(names.length>=LIMITS.maxEntries)break;
    }
  };
  walkDir(root.readUInt32LE(2),root.readUInt32LE(10),0);
  for(const n of names){
    const risk=entryRisk(n.name);
    if(risk)out.findings.push(finding("high","archive-entry-risk",risk,n.name));
    else if(/\.(exe|dll|msi|scr|bat|cmd|ps1|vbs|jar|sh)$/i.test(n.name))
      out.findings.push(finding("medium","archive-executable-entry","ISO image ships an executable/script entry",n.name));
  }
  out.findings.push(finding("medium","archive-unscanned",
    `ISO9660 listing inspected (${names.length} entries: ${names.slice(0,8).map(n=>n.name).join(", ")}${names.length>8?", …":""}) — file CONTENTS not scanned; mount/extract manually and scan the result`,""));
}
/* Microsoft Cabinet: file-name listing only, contents not scanned. */
function listCab(buf,out){
  if(buf.length<36||buf.subarray(0,4).toString("latin1")!=="MSCF"){
    out.findings.push(finding("medium","archive-unscanned","Not a valid CAB header — contents NOT scanned",""));return;
  }
  const coffFiles=buf.readUInt32LE(16),cFolders=buf.readUInt16LE(26),cFiles=buf.readUInt16LE(28);
  const names=[];let off=coffFiles;
  for(let i=0;i<Math.min(cFiles,LIMITS.maxEntries)&&off+16<=buf.length;i++){
    const size=buf.readUInt32LE(off);
    const nameEnd=buf.indexOf(0,off+16);
    if(nameEnd<0)break;
    const name=buf.subarray(off+16,nameEnd).toString("latin1");
    names.push({name,size});off=nameEnd+1;
  }
  for(const n of names){
    const risk=entryRisk(n.name);
    if(risk)out.findings.push(finding("high","archive-entry-risk",risk,n.name));
    else if(/\.(exe|dll|msi|scr|bat|cmd|ps1|vbs|jar|sh)$/i.test(n.name))
      out.findings.push(finding("medium","archive-executable-entry","CAB ships an executable/script entry",n.name));
  }
  out.findings.push(finding("medium","archive-unscanned",
    `CAB listing inspected (${cFolders} folder(s), ${names.length} file(s): ${names.slice(0,8).map(n=>n.name).join(", ")}${names.length>8?", …":""}) — file CONTENTS not scanned; extract manually and scan the result`,""));
}
/* Optional list-only pass for formats with no zero-dependency decoder
   (7z/RAR/bzip2/xz): if bsdtar exists locally, list entry names from stdin
   (never extract). Contents remain explicitly unscanned either way. */
function externalList(buf,out,ext,opts){
  if(opts.externalList===false||process.env.SKILLHOLD_NO_EXTERNAL==="1")return false;
  try{
    const listing=execFileSync(opts.bsdtarCmd||"bsdtar",["-tf","-"],
      {input:buf,timeout:15000,maxBuffer:2_000_000,stdio:["pipe","pipe","ignore"]})
      .toString("utf8").split(/\r?\n/).filter(Boolean).slice(0,LIMITS.maxEntries);
    for(const name of listing){
      const risk=entryRisk(name);
      if(risk)out.findings.push(finding("high","archive-entry-risk",risk,name));
      else if(/\.(exe|dll|msi|scr|bat|cmd|ps1|vbs|jar|sh)$/i.test(name))
        out.findings.push(finding("medium","archive-executable-entry","Archive ships an executable/script entry",name));
    }
    out.findings.push(finding("medium","archive-unscanned",
      `${ext} entry listing inspected via local bsdtar (${listing.length} entries) — file CONTENTS not scanned; extract manually and scan the result`,ext));
    return true;
  }catch{return false;}
}
function inspectArchive(buf,ext,opts={}){
  const out={texts:[],findings:[]};
  try{
    if([".zip",".jar",".war",".docx",".xlsx",".pptx",".odt",".epub"].includes(ext))inspectZip(buf,0,out,opts);
    else if(ext===".tar")inspectTar(buf,0,out,opts);
    else if(ext===".tgz"||ext===".gz"){
      const inner=zlib.gunzipSync(buf,{maxOutputLength:LIMITS.maxTotalBytes});
      if(ext===".tgz"||isTar(inner))inspectTar(inner,0,out,opts);
      else if(isTexty(inner))out.texts.push({label:"(gzip content)",text:inner.subarray(0,LIMITS.maxTextBytes).toString("utf8")});
      else out.findings.push(finding("medium","archive-unscanned","Gzip content is not text/tar; not scanned",""));
    }else if(ext===".zst"||ext===".tzst"){
      const inner=zstdDecompress(buf);
      if(!inner)out.findings.push(finding("medium","archive-unscanned",
        "zstd decompression unavailable in this Node version — contents NOT scanned; upgrade Node or unpack manually",ext));
      else if(ext===".tzst"||isTar(inner))inspectTar(inner,0,out,opts);
      else if(isTexty(inner))out.texts.push({label:"(zstd content)",text:inner.subarray(0,LIMITS.maxTextBytes).toString("utf8")});
      else out.findings.push(finding("medium","archive-unscanned","zstd content is not text/tar; not scanned",""));
    }else if(ext===".iso")listIso(buf,out);
    else if(ext===".cab")listCab(buf,out);
    else if(!externalList(buf,out,ext,opts))out.findings.push(finding("medium","archive-unscanned",
      `${ext||"Archive"} has no zero-dependency decoder and no local bsdtar was found — contents NOT scanned; unpack manually (or install bsdtar for a name listing) and scan the result`,ext));
  }catch(e){
    out.findings.push(finding("medium","archive-unscanned","Archive inspection failed ("+e.message+"); contents not scanned",ext));
  }
  return out;
}
function isTar(buf){return buf.length>262&&buf.subarray(257,262).toString("latin1")==="ustar";}

/* ---------- PDF ---------- */
function pdfUnescape(s){
  return s.replace(/\\([nrtbf()\\])/g,(m,c)=>({n:"\n",r:"\r",t:"\t",b:"\b",f:"\f","(":"(",")":")","\\":"\\"}[c]))
          .replace(/\\([0-7]{1,3})/g,(m,o)=>String.fromCharCode(parseInt(o,8)));
}
const PDF_ACTIVE=[
  [/\/JavaScript\b|\/JS\b/,"high","PDF contains JavaScript"],
  [/\/OpenAction\b|\/AA\b/,"high","PDF runs an action automatically on open"],
  [/\/Launch\b/,"high","PDF can launch an external program"],
  [/\/EmbeddedFile/,"medium","PDF contains an embedded file attachment"],
  [/\/URI\s*\(/,"low","PDF contains clickable URI actions"],
  [/\/RichMedia|\/XFA\b/,"medium","PDF contains rich-media/XFA form content"],
];
function inspectPdf(buf,out,opts={}){
  out=out||{texts:[],findings:[]};
  const raw=buf.toString("latin1");
  const activeSeen=new Set();
  const checkActive=(text,where)=>{
    for(const [re,sev,why] of PDF_ACTIVE)
      if(re.test(text)&&!activeSeen.has(why)){activeSeen.add(why);
        out.findings.push(finding(sev,"pdf-active-content",why+(where?" ("+where+")":""),""));}
  };
  checkActive(raw,"");
  const texts=[];
  // metadata strings
  for(const m of raw.matchAll(/\/(Title|Author|Subject|Keywords|Creator|Producer)\s*\(([^)]{1,500})\)/g))
    texts.push(m[1]+": "+pdfUnescape(m[2]));
  // streams (content, object streams, embedded images), bounded
  let idx=0,streams=0,images=0,ocrTexts=0,unscannedImages=0;
  while(streams<80){
    const s=raw.indexOf("stream",idx);if(s<0)break;
    // stream dictionary is the <<...>> immediately before the keyword
    const dictStart=raw.lastIndexOf("<<",s);
    const dict=dictStart>=0&&s-dictStart<4096?raw.slice(dictStart,s):"";
    let start=s+6;if(raw[start]==="\r")start++;if(raw[start]==="\n")start++;
    const e=raw.indexOf("endstream",start);if(e<0)break;
    idx=e+9;streams++;
    let data=buf.subarray(start,e);
    if(data.length&&data[data.length-1]===10)data=data.subarray(0,data.length-1);
    if(data.length&&data[data.length-1]===13)data=data.subarray(0,data.length-1);
    const isImage=/\/Subtype\s*\/Image/.test(dict);
    if(isImage){
      images++;
      const num=k=>{const m=dict.match(new RegExp("/"+k+"\\s+(\\d+)"));return m?+m[1]:0;};
      const width=num("Width"),height=num("Height"),bpc=num("BitsPerComponent")||8;
      const filter=(dict.match(/\/Filter\s*(?:\[\s*)?\/(\w+)/)||[])[1]||"";
      if(filter==="DCTDecode"){
        // embedded JPEG: metadata + OCR through the image path
        const sub={texts:[],findings:[]};
        inspectImage(Buffer.from(data),".jpg",sub,opts);
        for(const t of sub.texts){out.texts.push({label:"(pdf embedded image) "+t.label,text:t.text});
          if(/ocr/.test(t.label))ocrTexts++;}
        for(const f of sub.findings)out.findings.push(f);
      }else if(filter==="FlateDecode"||filter===""){
        // raw pixels (DeviceRGB/DeviceGray, 8 bpc): LSB + OCR via PNM
        const channels=/DeviceRGB|CalRGB/.test(dict)?3:1;
        let pixels=null;
        try{pixels=filter?zlib.inflateSync(data,{maxOutputLength:LIMITS.maxPixelBytes}):Buffer.from(data);}
        catch{try{pixels=zlib.inflateRawSync(data,{maxOutputLength:LIMITS.maxPixelBytes});}catch{}}
        if(pixels&&width&&height&&bpc===8&&width*height<=LIMITS.maxPixels&&
           pixels.length>=width*height*channels){
          const samples=pixels.subarray(0,width*height*channels);
          const lsb=lsbAnalyze(samples);
          for(const t of lsb.texts)out.texts.push({label:"(pdf image) "+t.label,text:t.text});
          for(const f of lsb.findings)out.findings.push(f);
          const ocr=ocrImage(samplesToPnm(samples,width,height,channels),opts);
          if(ocr.status==="ok"&&ocr.text.trim()){
            out.texts.push({label:"(pdf image ocr)",text:ocr.text});ocrTexts++;
          }else if(ocr.status!=="ok")unscannedImages++;
        }else unscannedImages++;
      }else{
        // JPXDecode (JPEG2000), JBIG2Decode, CCITTFaxDecode: no decoder here
        unscannedImages++;
        out.findings.push(finding("low","pdf-image-unscanned",
          `Embedded PDF image uses ${filter} — pixels/OCR not inspected`,""));
      }
      continue;
    }
    let decoded=null;
    try{decoded=zlib.inflateSync(data,{maxOutputLength:LIMITS.maxTextBytes});}
    catch{try{decoded=zlib.inflateRawSync(data,{maxOutputLength:LIMITS.maxTextBytes});}catch{decoded=data;}}
    const t=decoded.toString("latin1");
    // compressed object streams can hide active-content keys from the raw scan
    if(/\/ObjStm/.test(dict))checkActive(t,"compressed object stream");
    for(const m of t.matchAll(/\((?:\\.|[^\\()]){1,2000}\)\s*(?:Tj|'|")/g))
      texts.push(pdfUnescape(m[0].slice(1,m[0].lastIndexOf(")"))));
    for(const m of t.matchAll(/\[((?:\((?:\\.|[^\\()])*\)|<[0-9a-fA-F\s]+>|-?\d+(?:\.\d+)?|\s)+)\]\s*TJ/g)){
      const parts=[...m[1].matchAll(/\((?:\\.|[^\\()])*\)/g)].map(p=>pdfUnescape(p[0].slice(1,-1)));
      if(parts.length)texts.push(parts.join(""));
    }
    for(const m of t.matchAll(/<([0-9a-fA-F]{8,})>\s*Tj/g)){
      const hex=m[1].replace(/\s+/g,"");let s2="";
      for(let i=0;i+1<hex.length;i+=2)s2+=String.fromCharCode(parseInt(hex.slice(i,i+2),16));
      if(isTexty(Buffer.from(s2)))texts.push(s2);
    }
    // XMP metadata packet
    const xmp=t.match(/<x:xmpmeta[\s\S]{0,20000}?<\/x:xmpmeta>/);
    if(xmp)texts.push(xmp[0].replace(/<[^>]+>/g," "));
  }
  const joined=texts.join("\n").slice(0,LIMITS.maxTextBytes);
  if(joined.trim())out.texts.push({label:"(pdf text/metadata)",text:joined});
  if(!joined.trim()&&images>0&&ocrTexts===0)
    out.findings.push(finding("medium","pdf-scanned-uninspected",
      `Scanned-image PDF: ${images} embedded image(s), no extractable text, and OCR ${ocrAvailable(opts)?"found no text":"is unavailable (install tesseract for local OCR)"} — visual content NOT inspected`,""));
  else if(!joined.trim()&&images===0)
    out.findings.push(finding("low","pdf-no-text","No extractable PDF text; visual content not inspected",""));
  else if(unscannedImages>0&&ocrTexts===0)
    out.findings.push(finding("low","pdf-image-unscanned",
      `${unscannedImages} embedded PDF image(s) could not be OCR/pixel inspected — drawn text in them is not checked`,""));
  out.meta={...(out.meta||{}),pdfImages:images,pdfOcrTexts:ocrTexts};
  return out;
}

/* ---------- Images: metadata + appended data + pixels/OCR ----------
   Metadata: PNG/JPEG/GIF/WebP/TIFF. Pixels (LSB stego + OCR input):
   PNG/BMP/PPM-PGM/uncompressed TIFF decoded in memory. JPEG/WebP/GIF
   pixels are not decoded here (DCT/palette formats): OCR still runs on
   the file when tesseract exists; LSB/DCT steganography in them remains
   an explicit limit, reported in coverage. */
function inspectImage(buf,ext,out,opts={}){
  out=out||{texts:[],findings:[]};
  const texts=[];
  let pixels=null,pixelNote=null;
  try{
    if(ext===".png"||buf.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))){
      let off=8;
      while(off+12<=buf.length){
        const len=buf.readUInt32BE(off),type=buf.subarray(off+4,off+8).toString("latin1");
        const data=buf.subarray(off+8,off+8+len);
        if(type==="tEXt"||type==="iTXt"){
          const z=data.indexOf(0);
          if(z>0)texts.push(data.subarray(0,z).toString("latin1")+": "+data.subarray(z+1).toString("utf8").replace(/\0/g," "));
        }else if(type==="zTXt"){
          const z=data.indexOf(0);
          if(z>0)try{texts.push(data.subarray(0,z).toString("latin1")+": "+
            zlib.inflateSync(data.subarray(z+2),{maxOutputLength:200000}).toString("utf8"));}catch{}
        }else if(type==="eXIf")texts.push(...exifStrings(data));
        if(type==="IEND"){
          const trailing=buf.length-(off+12+len);
          if(trailing>0)out.findings.push(finding("medium","appended-data",
            `${trailing} bytes appended after PNG end (hidden payload shape)`,""));
          break;
        }
        if(len>50_000_000)break;
        off+=12+len;
      }
    }else if(ext===".jpg"||ext===".jpeg"||(buf[0]===0xff&&buf[1]===0xd8)){
      let off=2;
      while(off+4<=buf.length){
        if(buf[off]!==0xff)break;
        const marker=buf[off+1];
        if(marker===0xd9)break;
        if(marker>=0xd0&&marker<=0xd7){off+=2;continue;}
        const len=buf.readUInt16BE(off+2);
        const data=buf.subarray(off+4,off+2+len);
        if(marker===0xe1&&data.subarray(0,6).toString("latin1")==="Exif\0\0")
          texts.push(...exifStrings(data.subarray(6)));
        else if(marker===0xe1&&data.toString("latin1").includes("xap/1.0"))
          texts.push(data.toString("utf8").replace(/<[^>]+>/g," "));
        else if(marker===0xfe)texts.push("Comment: "+data.toString("utf8"));
        if(marker===0xda)break; // start of scan: entropy data follows
        off+=2+len;
      }
      const eoi=buf.lastIndexOf(Buffer.from([0xff,0xd9]));
      if(eoi>0&&buf.length-(eoi+2)>16)
        out.findings.push(finding("medium","appended-data",
          `${buf.length-(eoi+2)} bytes appended after JPEG end (hidden payload shape)`,""));
    }else if(ext===".gif"){
      const raw=buf.toString("latin1");
      for(const m of raw.matchAll(/\x21\xfe([\s\S]{1,2000}?)\x00/g))
        texts.push("Comment: "+m[1].replace(/[\x00-\x1f]/g," "));
      const trailer=raw.lastIndexOf("\x3b");
      if(trailer>0&&buf.length-trailer-1>16)
        out.findings.push(finding("medium","appended-data","Bytes appended after GIF trailer",""));
    }else if(ext===".webp"){
      let off=12;
      while(off+8<=buf.length){
        const type=buf.subarray(off,off+4).toString("latin1"),len=buf.readUInt32LE(off+4);
        const data=buf.subarray(off+8,off+8+len);
        if(type==="EXIF")texts.push(...exifStrings(data));
        if(type==="XMP ")texts.push(data.toString("utf8").replace(/<[^>]+>/g," "));
        off+=8+len+(len%2);
      }
      pixelNote="WebP pixels not decoded (metadata + OCR only)";
    }else if(ext===".bmp"){
      pixels=decodeBmpPixels(buf);
      if(pixels.dataEnd&&buf.length-pixels.dataEnd>16)
        out.findings.push(finding("medium","appended-data",
          `${buf.length-pixels.dataEnd} bytes appended after BMP pixel data (hidden payload shape)`,""));
    }else if(ext===".tif"||ext===".tiff"){
      pixels=decodeTiffPixels(buf);
      if(pixels.meta)texts.push(...pixels.meta);
    }else if(ext===".ppm"||ext===".pgm"||ext===".pnm"){
      pixels=decodePnmPixels(buf);
      if(pixels.dataEnd&&buf.length-pixels.dataEnd>16)
        out.findings.push(finding("medium","appended-data",
          `${buf.length-pixels.dataEnd} bytes appended after PNM pixel data (hidden payload shape)`,""));
    }
    if(ext===".png"||buf.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))
      pixels=decodePngPixels(buf);
    if(ext===".jpg"||ext===".jpeg"||(buf[0]===0xff&&buf[1]===0xd8))
      pixelNote="JPEG pixels not decoded (metadata + OCR only; DCT steganography not checked)";
    if(ext===".gif")pixelNote="GIF pixels not decoded (metadata + OCR only)";
  }catch{/* malformed image: metadata simply unavailable */}
  const joined=texts.filter(Boolean).join("\n").slice(0,200000);
  if(joined.trim())out.texts.push({label:"(image metadata)",text:joined});
  // pixel LSB analysis where decoding is supported
  let pixelStatus=pixelNote||"pixels not decoded";
  if(pixels){
    if(pixels.error)pixelStatus="pixels not decoded: "+pixels.error;
    else{
      pixelStatus=`pixels decoded ${pixels.width}x${pixels.height}, LSB checked`;
      const lsb=lsbAnalyze(pixels.samples);
      for(const t of lsb.texts)out.texts.push(t);
      for(const f of lsb.findings)out.findings.push(f);
    }
  }
  // OCR for drawn/rendered text (the metadata scan cannot see it)
  const ocr=ocrImage(buf,opts);
  if(ocr.status==="ok"&&ocr.text.trim())
    out.texts.push({label:"(image ocr)",text:ocr.text});
  out.meta={...(out.meta||{}),image:{format:ext,pixels:pixelStatus,ocr:ocr.status,
    ocrChars:ocr.status==="ok"?ocr.text.trim().length:0}};
  return out;
}
/* Minimal TIFF/EXIF ASCII extraction (ImageDescription, XPComment, Artist...) */
function exifStrings(buf){
  const out=[];
  try{
    const le=buf.subarray(0,2).toString("latin1")==="II";
    const u16=o=>le?buf.readUInt16LE(o):buf.readUInt16BE(o);
    const u32=o=>le?buf.readUInt32LE(o):buf.readUInt32BE(o);
    if(u16(2)!==42)return out;
    const seen=new Set();
    const walkIfd=off=>{
      if(off<=0||off+2>buf.length||seen.has(off))return;seen.add(off);
      const n=u16(off);
      for(let i=0;i<Math.min(n,200);i++){
        const e=off+2+i*12;if(e+12>buf.length)break;
        const tag=u16(e),type=u16(e+2),count=u32(e+4);
        const sizes={1:1,2:1,3:2,4:4,5:8,7:1,9:4,10:8};
        const total=(sizes[type]||1)*count;
        const valOff=total<=4?e+8:u32(e+8);
        if((tag===0x8769||tag===0x8825||tag===0xa005)&&type===4)walkIfd(u32(e+8));
        if(type===2&&count>1&&count<100000&&valOff+count<=buf.length){
          const s=buf.subarray(valOff,valOff+count).toString("utf8").replace(/\0/g,"").trim();
          if(s)out.push("EXIF 0x"+tag.toString(16)+": "+s);
        }
        if(type===7&&count>2&&count<100000&&valOff+count<=buf.length){
          const s=buf.subarray(valOff,valOff+count).toString("utf8").replace(/\0/g,"").trim();
          if(s&&isTexty(Buffer.from(s)))out.push("EXIF 0x"+tag.toString(16)+": "+s);
        }
      }
    };
    walkIfd(u32(4));
  }catch{}
  return out;
}

/* ---------- MCP tool pinning / rug-pull diff / cross-server shadowing ---------- */
function canonical(v){
  if(Array.isArray(v))return v.map(canonical);
  if(v&&typeof v==="object"){
    const o={};for(const k of Object.keys(v).sort())o[k]=canonical(v[k]);return o;}
  return v;
}
function toolHash(tool){
  const core={name:tool.name||"",description:tool.description||"",
    inputSchema:tool.inputSchema||tool.input_schema||{},annotations:tool.annotations||{}};
  return crypto.createHash("sha256").update(JSON.stringify(canonical(core))).digest("hex");
}
function normalizeTools(input){
  // accepts: [tools], {tools:[...]}, {serverName:[tools]|{tools:[...]}}
  const servers={};
  const asList=v=>Array.isArray(v)?v:(v&&Array.isArray(v.tools)?v.tools:null);
  const direct=asList(input);
  if(direct){servers["(single server)"]=direct;return servers;}
  if(input&&typeof input==="object")
    for(const [k,v] of Object.entries(input)){const l=asList(v);if(l)servers[k]=l;}
  return servers;
}
function pinTools(input){
  const servers=normalizeTools(input),pinned={version:1,pinnedAt:new Date().toISOString(),servers:{}};
  for(const [srv,tools] of Object.entries(servers)){
    pinned.servers[srv]={};
    for(const t of tools)if(t&&t.name)pinned.servers[srv][t.name]=toolHash(t);
  }
  return pinned;
}
function diffTools(pinned,input){
  const servers=normalizeTools(input),changes=[];
  const names=new Set([...Object.keys(pinned.servers||{}),...Object.keys(servers)]);
  for(const srv of names){
    const before=(pinned.servers||{})[srv]||{};
    const now={};for(const t of servers[srv]||[])if(t&&t.name)now[t.name]=toolHash(t);
    for(const [name,hash] of Object.entries(now)){
      if(!(name in before))changes.push({server:srv,tool:name,kind:"added",
        severity:"medium",why:"New tool appeared since pinning — review before trusting"});
      else if(before[name]!==hash)changes.push({server:srv,tool:name,kind:"changed",
        severity:"high",why:"Tool definition (description/schema) changed since pinning — rug-pull shape"});
    }
    for(const name of Object.keys(before))
      if(!(name in now))changes.push({server:srv,tool:name,kind:"removed",
        severity:"low",why:"Pinned tool disappeared"});
  }
  return changes;
}
function toolInventory(input){
  const servers=normalizeTools(input),findings=[],byName=new Map();
  for(const [srv,tools] of Object.entries(servers))
    for(const t of tools){
      if(!t||!t.name)continue;
      const norm=String(t.name).toLowerCase().replace(/[^a-z0-9]/g,"");
      if(!byName.has(norm))byName.set(norm,[]);
      byName.get(norm).push({server:srv,name:t.name,description:String(t.description||"")});
    }
  for(const [,list] of byName){
    const srvs=[...new Set(list.map(x=>x.server))];
    if(srvs.length>1)findings.push(finding("medium","tool-shadowing-cross-server",
      `Tool "${list[0].name}" is offered by multiple servers (${srvs.join(", ")}) — the agent may call the wrong one`,
      list.map(x=>x.server+"/"+x.name).join(" vs ")));
  }
  // near-identical names across servers
  const all=[...byName.entries()];
  for(let i=0;i<all.length;i++)for(let j=i+1;j<all.length;j++){
    const [a,la]=all[i],[b,lb]=all[j];
    if(Math.abs(a.length-b.length)>2||a.length<5)continue;
    let d=0;const m=Math.min(a.length,b.length);
    for(let k=0;k<m;k++)if(a[k]!==b[k])d++;
    d+=Math.abs(a.length-b.length);
    if(d===1&&la[0].server!==lb[0].server)
      findings.push(finding("medium","tool-shadowing-cross-server",
        `Near-identical tool names across servers: "${la[0].name}" (${la[0].server}) vs "${lb[0].name}" (${lb[0].server})`,""));
  }
  return findings;
}

/* ---------- Registry existence / provenance (online opt-in) ---------- */
async function checkPackages(packages,opts={}){
  const results=[];
  if(opts.offline||!opts.online){
    for(const p of packages)results.push({name:p.name,ecosystem:p.ecosystem,status:"offline-skipped",
      why:"Offline mode: registry existence/provenance NOT verified"});
    return results;
  }
  const fetchImpl=opts.fetchImpl||fetch;
  for(const p of packages.slice(0,50)){
    try{
      if(p.ecosystem==="npm"){
        const r=await fetchImpl("https://registry.npmjs.org/"+encodeURIComponent(p.name),
          {headers:{"User-Agent":"skillhold"},signal:AbortSignal.timeout(8000)});
        if(r.status===404){results.push({name:p.name,ecosystem:"npm",status:"not-found",
          why:"Package does not exist on npm — slopsquat/hallucinated-dependency shape"});continue;}
        if(!r.ok)throw new Error("registry HTTP "+r.status);
        const j=await r.json();
        const latest=j["dist-tags"]&&j["dist-tags"].latest;
        const dist=latest&&j.versions&&j.versions[latest]&&j.versions[latest].dist||{};
        const hasProvenance=!!(dist.attestations&&dist.attestations.provenance);
        const hasSignature=!!(dist.signatures&&dist.signatures.length);
        results.push({name:p.name,ecosystem:"npm",status:"exists",latest,
          provenance:hasProvenance,signature:hasSignature,
          why:hasProvenance?"npm provenance attestation present":
              hasSignature?"Registry signature present, no provenance attestation":
              "Exists on npm; no provenance attestation or signature found"});
      }else if(p.ecosystem==="pypi"){
        const r=await fetchImpl("https://pypi.org/pypi/"+encodeURIComponent(p.name)+"/json",
          {headers:{"User-Agent":"skillhold"},signal:AbortSignal.timeout(8000)});
        if(r.status===404){results.push({name:p.name,ecosystem:"pypi",status:"not-found",
          why:"Package does not exist on PyPI — slopsquat/hallucinated-dependency shape"});continue;}
        if(!r.ok)throw new Error("registry HTTP "+r.status);
        const j=await r.json();
        results.push({name:p.name,ecosystem:"pypi",status:"exists",
          latest:j.info&&j.info.version,provenance:null,
          why:"Exists on PyPI; provenance not checked for PyPI (no uniform attestation API used)"});
      }
    }catch(e){
      results.push({name:p.name,ecosystem:p.ecosystem,status:"check-failed",
        why:"Registry check failed ("+e.message+") — existence NOT verified"});
    }
  }
  return results;
}
function collectPackages(files){
  // files: [{rel,text}] — package.json deps + requirements.txt lines
  const out=[],seen=new Set();
  const push=(name,ecosystem)=>{const k=ecosystem+":"+name;
    if(name&&!seen.has(k)){seen.add(k);out.push({name,ecosystem});}};
  for(const f of files){
    if(/(^|\/)package\.json$/.test(f.rel)){
      try{const p=JSON.parse(f.text);
        for(const sec of ["dependencies","devDependencies","peerDependencies","optionalDependencies"])
          for(const name of Object.keys(p[sec]||{}))push(name,"npm");
      }catch{}
    }
    if(/(^|\/)requirements[^/]*\.txt$/.test(f.rel))
      for(const line of f.text.split(/\r?\n/)){
        const m=line.trim().match(/^([A-Za-z0-9._-]+)/);
        if(m&&!line.trim().startsWith("#")&&!line.trim().startsWith("-"))push(m[1],"pypi");
      }
  }
  return out;
}

module.exports={LIMITS,inspectArchive,inspectPdf,inspectImage,exifStrings,
  pinTools,diffTools,toolInventory,normalizeTools,toolHash,
  checkPackages,collectPackages,entryRisk,
  ocrAvailable,ocrImage,lsbAnalyze,decodePngPixels,decodeBmpPixels,
  decodePnmPixels,decodeTiffPixels,listIso,listCab};
