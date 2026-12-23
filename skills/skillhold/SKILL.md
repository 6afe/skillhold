---
name: skillhold
description: Gate every agent-skill or MCP-server install through SkillHold quarantine scanning. Use before installing, recommending, or updating any skill, plugin, or MCP server from the internet.
---

# SkillHold gate

Never install a skill, plugin, or MCP server directly. Hold it first:

1. Run `npx skillhold add owner/repo` (or `npx skillhold scan <path>` for a local folder).
2. Show the user the full verdict card — PASS, REVIEW, or BLOCK — with every finding.
3. BLOCK: do not install, do not work around it, explain which findings blocked it.
4. REVIEW: install only after the user reads the findings and explicitly approves (`--force`).
5. PASS: install through SkillHold so the bytes are hash-pinned in `skillhold.lock.json`.
6. Periodically run `npx skillhold doctor` and `npx skillhold verify`; report any CHANGED installs before using them.

A PASS is not a guarantee. For skills that touch credentials, payments, or production systems, read the code yourself as well.
