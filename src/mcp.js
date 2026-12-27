#!/usr/bin/env node
"use strict";
// Minimal MCP stdio server exposing one tool: skillhold_scan.
// Newline-delimited JSON-RPC 2.0, no dependencies.
const readline=require("readline");
const {scan}=require("./scan");
const {card}=require("./report");
const rl=readline.createInterface({input:process.stdin});
const send=o=>process.stdout.write(JSON.stringify(o)+"\n");
rl.on("line",line=>{
  let msg;try{msg=JSON.parse(line);}catch{return;}
  const {id,method,params}=msg;
  if(method==="initialize")send({jsonrpc:"2.0",id,result:{protocolVersion:params&&params.protocolVersion||"2024-11-05",capabilities:{tools:{}},serverInfo:{name:"skillhold",version:require("../package.json").version}}});
  else if(method==="notifications/initialized")return;
  else if(method==="tools/list")send({jsonrpc:"2.0",id,result:{tools:[{name:"skillhold_scan",description:"Statically scan an agent skill / MCP folder before installing it. Returns PASS, REVIEW, or BLOCK with file:line findings. Never executes scanned code.",inputSchema:{type:"object",properties:{path:{type:"string",description:"Local path to the skill folder to scan"}},required:["path"]},annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}}]}});
  else if(method==="tools/call"){
    try{
      const r=scan(params.arguments.path);
      send({jsonrpc:"2.0",id,result:{content:[{type:"text",text:card(r)+"\n\n"+JSON.stringify(r,null,2)}],isError:r.verdict==="BLOCK"}});
    }catch(e){send({jsonrpc:"2.0",id,result:{content:[{type:"text",text:"skillhold error: "+e.message}],isError:true}});}
  }
  else if(id!==undefined)send({jsonrpc:"2.0",id,error:{code:-32601,message:"Method not found: "+method}});
});
