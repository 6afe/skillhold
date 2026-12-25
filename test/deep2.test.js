"use strict";
/* Benign/structural fixtures only: images, archives and PDFs built in-test
   with harmless content. No malicious samples, nothing executed. */
const test=require("node:test"),assert=require("node:assert"),fs=require("fs"),
  os=require("os"),path=require("path"),zlib=require("zlib");
const {execFileSync}=require("child_process");
const {scan}=require("../src/scan");
const deep=require("../src/deep");
const tmp=()=>fs.mkdtempSync(path.join(os.tmpdir(),"sh-deep2-"));
function crc32(buf){let t=crc32.t;if(!t){t=crc32.t=[];for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xedb88320^(c>>>1):c>>>1;t[n]=c>>>0;}}
  let c=0xffffffff;for(const b of buf)c=t[(c^b)&0xff]^(c>>>8);return (c^0xffffffff)>>>0;}
function pngChunk(type,data){const len=Buffer.alloc(4);len.writeUInt32BE(data.length);
  const body=Buffer.concat([Buffer.from(type),data]);const crc=Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));return Buffer.concat([len,body,crc]);}
/* RGB PNG; optional benign phrase embedded in pixel LSBs. */
function makePng(width,height,lsbText){
  const rows=[];
  const bits=[];
  if(lsbText)for(const ch of Buffer.from(lsbText))for(let k=7;k>=0;k--)bits.push((ch>>k)&1);
  let bi=0;
  for(let y=0;y<height;y++){
    const row=Buffer.alloc(1+width*3);
    for(let x=0;x<width*3;x++){
      let v=(x*7+y*13)%200+20; // smooth-ish benign gradient
      if(bi<bits.length)v=(v&0xfe)|bits[bi++];
      row[1+x]=v;
    }
    rows.push(row);
  }
  const ihdr=Buffer.alloc(13);
  ihdr.writeUInt32BE(width,0);ihdr.writeUInt32BE(height,4);
  ihdr[8]=8;ihdr[9]=2;
  return Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]),
    pngChunk("IHDR",ihdr),
    pngChunk("IDAT",zlib.deflateSync(Buffer.concat(rows))),
    pngChunk("IEND",Buffer.alloc(0))]);
}
function makeTar(entries){
  const parts=[];
  for(const {name,data,type="0"} of entries){
    const h=Buffer.alloc(512);h.write(name.slice(0,100),0,100);h.write("0000644\0",100,8);
    h.write(data.length.toString(8).padStart(11,"0")+"\0",124,12);
    h.write("        ",148,8);h[156]=type.charCodeAt(0);h.write("ustar\0",257,6);
    let sum=0;for(const b of h)sum+=b;h.write(sum.toString(8).padStart(6,"0")+"\0 ",148,8);
    parts.push(h,data,Buffer.alloc((512-data.length%512)%512));
  }
  parts.push(Buffer.alloc(1024));return Buffer.concat(parts);
}

test("png pixels decode; benign LSB phrase is detected and extracted",()=>{
  const clean=deep.inspectImage(makePng(64,64,null),".png",null,{ocr:false});
  assert.ok(!clean.findings.some(f=>f.rule==="possible-steganography"));
  assert.match(clean.meta.image.pixels,/LSB checked/);
  const hidden=deep.inspectImage(makePng(64,64,"hello benign notes for the team"),".png",null,{ocr:false});
  assert.ok(hidden.findings.some(f=>f.rule==="possible-steganography"));
  assert.ok(hidden.texts.some(t=>/hello benign notes/.test(t.text)));
});
test("bmp and ppm pixels decode with appended-data detection",()=>{
  const w=32,h=32,rowBytes=Math.floor((24*w+31)/32)*4;
  const bmp=Buffer.alloc(54+rowBytes*h);
  bmp.write("BM",0);bmp.writeUInt32LE(bmp.length,2);bmp.writeUInt32LE(54,10);
  bmp.writeUInt32LE(40,14);bmp.writeInt32LE(w,18);bmp.writeInt32LE(h,22);
  bmp.writeUInt16LE(24,28);
  for(let i=54;i<bmp.length;i++)bmp[i]=(i*3)%180+30;
  const rb=deep.inspectImage(Buffer.concat([bmp,Buffer.from("trailing bytes here!")]),".bmp",null,{ocr:false});
  assert.match(rb.meta.image.pixels,/LSB checked/);
  assert.ok(rb.findings.some(f=>f.rule==="appended-data"));
  const ppm=Buffer.concat([Buffer.from("P6\n16 16\n255\n"),Buffer.alloc(16*16*3,120)]);
  const rp=deep.inspectImage(ppm,".ppm",null,{ocr:false});
  assert.match(rp.meta.image.pixels,/LSB checked/);
});
test("ocr pipeline uses local tesseract when present (fake benign binary)",{skip:process.platform==="win32"},()=>{
  const d=tmp();
  const fake=path.join(d,"tesseract");
  fs.writeFileSync(fake,"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo fake-1.0; exit 0; fi\ncat >/dev/null\necho 'a benign diagram label'\n");
  fs.chmodSync(fake,0o755);
  const res=deep.inspectImage(makePng(32,32,null),".png",null,{ocrCmd:fake});
  assert.equal(res.meta.image.ocr,"ok");
  assert.ok(res.texts.some(t=>/benign diagram label/.test(t.text)));
  const off=deep.inspectImage(makePng(32,32,null),".png",null,{ocr:false});
  assert.equal(off.meta.image.ocr,"disabled");
  const missing=deep.ocrImage(makePng(8,8,null),{ocrCmd:path.join(d,"nope")});
  assert.equal(missing.status,"unavailable");
  fs.rmSync(d,{recursive:true,force:true});
});
test("scanned-image pdf: embedded image counted, OCR gap explicit",()=>{
  const jpeg=Buffer.from([0xff,0xd8,0xff,0xd9]);
  const pdf=Buffer.concat([Buffer.from(
    "%PDF-1.4\n1 0 obj<</Subtype/Image/Width 10/Height 10/ColorSpace/DeviceRGB"+
    "/BitsPerComponent 8/Filter/DCTDecode/Length "+jpeg.length+">>stream\n"),
    jpeg,Buffer.from("\nendstream endobj\n%%EOF")]);
  const res=deep.inspectPdf(pdf,null,{ocr:false});
  assert.equal(res.meta.pdfImages,1);
  assert.ok(res.findings.some(f=>f.rule==="pdf-scanned-uninspected"&&f.severity==="medium"));
});
test("zstd tar and pax longname tar are inspected",()=>{
  const tar=makeTar([{name:"readme.txt",data:Buffer.from("hello notes")}]);
  if(typeof zlib.zstdCompressSync==="function"){
    const res=deep.inspectArchive(zlib.zstdCompressSync(tar),".tzst",{ocr:false});
    assert.ok(res.texts.some(t=>/hello notes/.test(t.text)));
  }
  const longName="a/very/long/path/that/keeps/going/and/going/notes.txt";
  const paxData=Buffer.from("30 path="+longName+"\n");
  const paxTar=makeTar([{name:"pax",data:paxData,type:"x"},
    {name:"short.txt",data:Buffer.from("pax content here")}]);
  const res2=deep.inspectArchive(paxTar,".tar",{ocr:false});
  assert.ok(res2.texts.some(t=>t.label===longName&&/pax content/.test(t.text)));
});
test("iso and cab listings are explicit about unscanned contents",()=>{
  const iso=Buffer.alloc(20*2048);
  const vd=16*2048;iso[vd]=1;iso.write("CD001",vd+1,"latin1");
  const root=iso.subarray(vd+156,vd+156+34);
  root[0]=34;root.writeUInt32LE(17,2);root.writeUInt32LE(2048,10);root[25]=2;root[32]=1;
  const dir=17*2048;let off=dir;
  const rec=(name,flags,size)=>{
    const r=Buffer.alloc(33+name.length+(name.length%2?0:1));
    r[0]=r.length;r.writeUInt32LE(18,2);r.writeUInt32LE(size,10);
    r[25]=flags;r[32]=name.length;r.write(name,33,"latin1");
    r.copy(iso,off);off+=r.length;
  };
  rec("\x00",2,2048);rec("README.TXT;1",0,10);rec("SETUP.EXE;1",0,99);
  const ri=deep.inspectArchive(iso,".iso",{});
  assert.ok(ri.findings.some(f=>f.rule==="archive-unscanned"&&/CONTENTS not scanned/.test(f.why)));
  assert.ok(ri.findings.some(f=>f.rule==="archive-executable-entry"));
  const cab=Buffer.alloc(36+16+16);
  cab.write("MSCF",0,"latin1");cab.writeUInt32LE(36,16);
  cab.writeUInt16LE(1,26);cab.writeUInt16LE(1,28);
  cab.writeUInt32LE(5,36);cab.write("notes.txt\0",36+16,"latin1");
  const rc=deep.inspectArchive(cab,".cab",{});
  assert.ok(rc.findings.some(f=>f.rule==="archive-unscanned"&&/notes\.txt/.test(f.why)));
});
test("scan coverage, exclude, no-hash, cli quiet/multi-path",()=>{
  const d=tmp();
  fs.writeFileSync(path.join(d,"SKILL.md"),"---\nname: tidy\ndescription: Organize notes.\n---\nOrganize notes.\n");
  fs.writeFileSync(path.join(d,"pic.png"),makePng(32,32,null));
  fs.writeFileSync(path.join(d,"skipme.md"),"ordinary notes\n");
  const r=scan(d,{ocr:false,exclude:["skipme"],noHash:true});
  assert.equal(r.hash,null);
  assert.equal(r.coverage.images,1);
  assert.ok(r.coverage.files>=2&&typeof r.durationMs==="number");
  const cli=path.join(__dirname,"..","bin","skillhold.js");
  const out=execFileSync(process.execPath,[cli,"scan",d,d,"--quiet","--no-ocr"],{encoding:"utf8"});
  assert.equal(out.trim().split("\n").length,2);
  assert.match(out,/PASS|REVIEW/);
  fs.rmSync(d,{recursive:true,force:true});
});
