# I built a quarantine gate for agent skills, because installing them blind is wild

Skills and MCP servers execute with your permissions. Before SkillHold, my
install flow was: clone, copy into ~/.claude/skills, hope.

SkillHold changes one thing: nothing reaches the agent until it passes
inspection in quarantine — identity checks (new account? impersonated name?)
plus content rules (install hooks, credential access paired with network
calls, "do not tell the user", hidden unicode). Installs are hash-pinned;
`verify` catches silent changes later; `doctor` audits what is already there.

Try it: `npx skillhold doctor` — then tell me what it flags on your machine.
(I am the author; MIT, zero dependencies.)
