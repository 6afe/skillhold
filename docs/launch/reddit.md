r/ClaudeCode / r/ClaudeAI draft (check karma + self-promo rules first;
disclose authorship; do not cross-post identical text):

Title: I made SkillHold — it quarantines and scans skills before your agent can see them

After the recent wave of impersonated/malicious skills, I wanted an install
gate: clone to quarantine, identity + content scan, verdict card
(PASS/REVIEW/BLOCK with file:line), hash-pinned install, and a doctor mode
for skills already installed. Zero deps, local, deterministic.

npx skillhold doctor

Author here — false-positive reports are the most useful feedback.
