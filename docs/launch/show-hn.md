Title: Show HN: SkillHold – quarantine gate that scans agent skills before install

Agent skills run with your permissions and follow instructions you never see.
Directories grew faster than review, so I built the front door I wanted:

npx skillhold add owner/repo

It clones into a quarantine folder the agent cannot see, checks identity
(owner/repo age, name impersonation of popular skills) and content
(install hooks, pipe-to-shell, credential access + exfiltration, stealth
instructions, hidden unicode), then installs only the exact scanned bytes,
hash-pinned in a lockfile. BLOCK refuses; REVIEW needs explicit --force.
`skillhold doctor` scans what you already installed.

Zero dependencies, deterministic rules, no LLM, never executes scanned code.
Honest limit: PASS is not a guarantee. Feedback on false positives welcome.
