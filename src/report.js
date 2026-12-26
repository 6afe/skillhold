"use strict";
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const COLOR={PASS:"#16a34a",REVIEW:"#d97706",BLOCK:"#dc2626"};
const ANSI={PASS:"\x1b[32m",REVIEW:"\x1b[33m",BLOCK:"\x1b[31m",reset:"\x1b[0m",
  high:"\x1b[31m",medium:"\x1b[33m",low:"\x1b[90m"};
/* Short remediation hints for the rules users hit most. */
const FIX={
  "install-hook":"Remove install-time scripts, or vendor the code so nothing runs at install.",
  "pipe-to-shell":"Never pipe a download into a shell; pin and review the exact bytes instead.",
  "credential-access":"A skill should not read credential stores; remove that access.",
  "exfiltration":"Remove the outbound send, or prove the payload contains no secrets.",
  "stealth-instruction":"Delete instructions that hide behaviour from the user.",
  "prompt-injection":"Delete instruction-override language from skill content.",
  "possible-impersonation":"Verify the author is the real publisher before trusting the name.",
  "archive-unscanned":"Unpack manually and scan the extracted folder.",
  "pdf-scanned-uninspected":"Install tesseract for local OCR, or read the PDF visually.",
  "image-unscanned":"Convert to PNG/JPEG and re-scan, or inspect visually.",
  "possible-steganography":"Inspect the image source; hidden LSB text is not normal for a skill asset.",
  "hidden-payload":"Treat as hostile until the hidden payload is explained.",
  "symlink":"Remove symlinks that point outside the package.",
  "binary-file":"Ship source instead of binaries, or expect BLOCK/REVIEW.",
  "mcp-unpinned-package":"Pin the exact package version instead of auto-installing latest.",
  "remote-instructions":"Bundle instructions in the package; do not fetch them live.",
  "memory-poisoning":"Do not write to persistent agent memory/identity files.",
  "agent-hook":"Review every auto-running hook command before enabling.",
  "endpoint-hijack":"Remove model-API endpoint redirection.",
  "shipped-credential-file":"Remove key/credential files from the package and rotate them.",
  "container-privilege":"Drop --privileged/host mounts/docker.sock; run least-privilege.",
  "container-host-access":"Remove host namespaces/hostPath/devices/unconfined profiles; isolate the container.",
  "container-unpinned":"Pin the image by version and digest (@sha256:…).",
  "mcp-stdio-injection":"Pass plain argv values; never shell metacharacters in MCP args.",
  "cleartext-mcp":"Use HTTPS (or local stdio) for remote MCP; rotate any sent tokens.",
  "token-in-url":"Move the token to a header/env var and rotate it.",
  "scope-creep":"Request the narrowest scopes the tool actually needs.",
  "auto-approve-config":"Remove auto-approve / workspace-trust bypass settings.",
  "shadow-mcp-server":"Register MCP servers only with explicit user consent.",
  "audit-evasion":"Keep audit logs intact; never disable or delete them.",
  "split-flow-evasion":"Download, verify, and execute reviewed bytes in one auditable flow.",
  "model-deserialization":"Use safetensors and weights_only loading; never trust_remote_code.",
  "model-file":"Verify the model source and pin its hash before loading.",
  "hardcoded-secret":"Remove the embedded credential and rotate it; load secrets from the environment.",
  "tls-verification-disabled":"Re-enable TLS verification; pin a CA bundle for private endpoints instead.",
  "supply-chain":"Use the default registry/feed, or pin the alternate source and say why it is trusted.",
  "auto-exec-config":"Review every command this config runs automatically, or remove the config.",
  "git-hook":"Review hook commands and their pinned revisions before enabling.",
  "dependency-source-override":"Use the registry release, or pin the replacement by commit/hash and say why.",
  "unicode-evasion":"Rewrite the text in plain characters so reviewers see exactly what the agent reads.",
  "install-directive":"Remove install-time run instructions; a skill should only act when invoked, after the user reviews its scripts.",
  "self-modification":"Ship code that does not overwrite/delete itself, so what was reviewed is what stays on disk.",
  "tool-shadowing":"Remove instructions that steer other tools or manipulate tool selection; describe only what this tool does.",
  "undeclared-tool-use":"Declare every tool the skill actually needs in allowed-tools, or remove the undeclared execution code.",
  "editor-extension-prompt":"Verify each recommended extension's publisher before accepting the install prompt.",
};
function coverageLine(r){
  const c=r.coverage;if(!c)return null;
  const parts=[`${c.files} file(s)`];
  if(c.archives)parts.push(`${c.archives} archive(s)`);
  if(c.pdfs)parts.push(`${c.pdfs} PDF(s)`);
  if(c.images)parts.push(`${c.images} image(s)`);
  if(c.ocrOk)parts.push(`OCR ok x${c.ocrOk}`);
  if(c.ocrUnavailable)parts.push(`OCR unavailable x${c.ocrUnavailable}`);
  if(c.suppressedFindings)parts.push(`${c.suppressedFindings} repeat finding(s) capped`);
  if(r.durationMs!=null)parts.push(`${r.durationMs} ms`);
  return "coverage: "+parts.join(" · ");
}
function card(r,opts={}){
  const max=opts.maxFindings??12;
  const paint=(sev,s)=>opts.color?ANSI[sev]+s+ANSI.reset:s;
  const lines=[`SkillHold  ${paint(r.verdict,r.verdict)}  ${r.target}`,
    `${r.counts.high} high · ${r.counts.medium} medium · ${r.counts.low} low`];
  const cov=coverageLine(r);if(cov)lines.push(cov);
  const unscanned=(r.coverage&&r.coverage.unscanned)||[];
  if(unscanned.length)
    lines.push(`⚠ ${unscanned.length} item(s) NOT fully scanned — verdict does not cover them (see findings)`);
  for(const f of r.findings.slice(0,max)){
    lines.push(`[${paint(f.severity,f.severity)}] ${f.rule} ${f.file?f.file+":"+f.line:""} — ${f.why}`);
    if(opts.fixes!==false&&FIX[f.rule]&&(f.severity==="high"||f.severity==="medium"))
      lines.push(`    fix: ${FIX[f.rule]}`);
  }
  if(r.findings.length>max)lines.push(`… and ${r.findings.length-max} more (use --json or --html for all)`);
  if(r.hash)lines.push(`sha256 ${r.hash.sha256.slice(0,16)}… (${r.hash.files} files)`);
  return lines.join("\n");
}
function html(reports){
  const list=Array.isArray(reports)?reports:[reports];
  const sections=list.map(r=>{
    const cov=coverageLine(r);
    const unscanned=(r.coverage&&r.coverage.unscanned)||[];
    return `<section><h2><span class="badge" style="background:${COLOR[r.verdict]}">${r.verdict}</span> ${esc(r.target)}</h2>
<p class="meta">${r.counts.high} high · ${r.counts.medium} medium · ${r.counts.low} low · scanned ${esc(r.scannedAt)}${r.hash?` · sha256 <code>${esc(r.hash.sha256)}</code> (${r.hash.files} files, ${r.hash.bytes} bytes)`:""}${cov?`<br>${esc(cov)}`:""}</p>
${unscanned.length?`<p class="warn">⚠ ${unscanned.length} item(s) were NOT fully scanned. This verdict does not cover: ${unscanned.map(u=>`<code>${esc(u.file||u.rule)}</code>`).join(", ")}. Unpack/convert and re-scan, or inspect manually.</p>`:""}
${r.findings.length?`<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Why</th><th>Evidence</th><th>Fix</th></tr></thead><tbody>${r.findings.map(f=>`<tr><td class="sev ${f.severity}">${f.severity}</td><td><code>${esc(f.rule)}</code></td><td><code>${esc(f.file)}${f.line?":"+f.line:""}</code></td><td>${esc(f.why)}</td><td><code>${esc(f.evidence)}</code></td><td>${esc(FIX[f.rule]||"")}</td></tr>`).join("")}</tbody></table>`:"<p>No findings.</p>"}
</section>`;}).join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SkillHold report</title><style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#111827}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border:1px solid #e5e7eb;padding:.45rem;text-align:left;vertical-align:top}.badge{color:#fff;padding:.15rem .6rem;border-radius:999px;font-size:.85rem}.meta{color:#6b7280}.warn{background:#fef3c7;border:1px solid #f59e0b;padding:.6rem;border-radius:.5rem}.sev{font-weight:700}.high{color:#dc2626}.medium{color:#d97706}.low{color:#6b7280}code{word-break:break-all}@media(prefers-color-scheme:dark){body{background:#0b1220;color:#e5e7eb}th,td{border-color:#1f2937}.warn{background:#451a03}}</style></head>
<body><h1>🛡️ SkillHold report</h1><p>Static pre-install scan. SkillHold never executes scanned code. A PASS is not a guarantee — read the code of anything you install. Items marked NOT scanned are outside the verdict.</p>${sections}</body></html>`;
}
function badge(r){return `https://img.shields.io/badge/SkillHold-${r.verdict}-${COLOR[r.verdict].slice(1)}`;}
function sarif(reports,version="0.0.0"){
  const list=Array.isArray(reports)?reports:[reports];
  const level={high:"error",medium:"warning",low:"note"};
  const rules=[...new Map(list.flatMap(r=>r.findings).map(f=>[f.rule,{id:f.rule,name:f.rule,shortDescription:{text:f.why},fullDescription:{text:f.why},help:{text:FIX[f.rule]||f.why},defaultConfiguration:{level:level[f.severity]||"warning"}}])).values()];
  const results=list.flatMap(r=>r.findings.map(f=>({ruleId:f.rule,level:level[f.severity]||"warning",message:{text:`${f.why}${f.evidence?" — "+f.evidence:""}`},locations:[{physicalLocation:{artifactLocation:{uri:f.file||r.target},region:{startLine:Math.max(1,f.line||1)}}}] ,properties:{verdict:r.verdict,target:r.target}})));
  return JSON.stringify({$schema:"https://json.schemastore.org/sarif-2.1.0.json",version:"2.1.0",runs:[{tool:{driver:{name:"SkillHold",version,informationUri:"https://github.com/6afe/skillhold",rules}},results,properties:{targets:list.map(r=>({target:r.target,verdict:r.verdict,coverage:r.coverage||null,durationMs:r.durationMs??null}))}}]},null,2);
}
module.exports={card,html,badge,esc,sarif,FIX,coverageLine};
