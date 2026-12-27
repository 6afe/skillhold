"use strict";
/* The MCP tool must declare all four annotations explicitly:
   directories (OpenAI's, per M8ven's audit 2026-12-27) reject tools
   missing any of them. skillhold_scan only reads a local folder and
   never executes or fetches, so read-only/non-destructive/idempotent/
   closed-world is the honest declaration. */
const test=require("node:test"),assert=require("node:assert/strict");
const {spawnSync}=require("child_process"),path=require("path");

test("tools/list declares all four annotations on skillhold_scan",()=>{
  const input=JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})+"\n";
  const r=spawnSync(process.execPath,[path.join(__dirname,"..","src","mcp.js")],
    {input,encoding:"utf8",timeout:10000});
  assert.equal(r.status,0,r.stderr);
  const tool=JSON.parse(r.stdout.trim()).result.tools[0];
  assert.equal(tool.name,"skillhold_scan");
  assert.deepEqual(tool.annotations,{
    readOnlyHint:true,destructiveHint:false,
    idempotentHint:true,openWorldHint:false});
});
