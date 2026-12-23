# 🛡️ SkillHold

**Held until vetted.** Hold agent skills in quarantine until they pass inspection.

Agent skills and MCP servers run with your permissions, read your files, and follow instructions you never see. Directories grew faster than their review: impersonated names, install-time scripts, and credential stealers have shipped as "skills". SkillHold is the missing front door — a zero-dependency, local, deterministic gate that inspects a skill **before** your agent can see it, and only installs the exact bytes it scanned.

![SkillHold demo](assets/demo.svg)

```bash
npx skillhold add owner/repo          # quarantine → scan → install pinned, or refuse
npx skillhold doctor                  # scan everything already installed
npx skillhold scan ./some-skill       # one folder, verdict card
npx skillhold verify                  # re-hash installs against the lockfile
```

## The verdict card

```
SkillHold  BLOCK  frontend-design-pro
4 high · 5 medium · 0 low
[high] install-hook package.json:1 — Runs code automatically at install time
[high] pipe-to-shell setup.js:2 — Downloads remote code and executes it immediately
[high] credential-access setup.js:3 — Accesses credential or browser-secret locations
[high] exfiltration setup.js:4 — Sends secret-looking data over the network
[medium] possible-impersonation — Name resembles popular skill "frontend-design"
```

Exit codes: `0` PASS · `1` REVIEW · `2` BLOCK · `3` error. `--json` for machines, `--html report.html` for humans, `--sarif report.sarif` for GitHub code scanning, `--badge` for your README. `skillhold rules` lists every detection rule.

## How `add` works

1. **Quarantine** — the repo is cloned (or the folder copied) into a temp directory your agent never reads.
2. **Identity scan** — owner account age, repository age, stars, license (GitHub API), plus name-impersonation checks against popular skills (`frontend-design-pro`, one-edit typosquats).
3. **Content scan** — deterministic rules, no LLM, no network, never executes scanned code:
   - install hooks (`postinstall`…), pipe-to-shell, remote-code downloads, reverse shells, encoded payloads
   - credential access (`~/.ssh`, cloud credentials, browser secret stores, wallets) and secret exfiltration (incl. markdown-image and DNS shapes)
   - stealth instructions ("do not tell the user", "ignore previous instructions"), hidden/bidi/tag unicode, homoglyphs
   - throwaway hosts and webhook sinks, persistence, destructive commands, privilege escalation, miners, keyloggers, unrestricted tool permissions
   - binaries/archives/macros detected by magic bytes (even renamed), symlinks escaping the package, MCP shell/unpinned/remote configs
   - **decoded re-scan**: base64/hex/escape/char-code/concatenated/reversed/URL-encoded payloads are decoded as text and scanned again — never executed
   - **combination rules**: credentials+network, shell+network, obfuscation+exec, injection+credentials across files
4. **Pinned install** — PASS installs; REVIEW needs `--force`; BLOCK refuses and deletes quarantine. Installed bytes are re-hashed and must match the scanned hash, then pinned in `skillhold.lock.json`. `skillhold verify` later detects any silent change.

Credential *mentions* alone are REVIEW, not BLOCK — a skill that explains SSH keys is not a stealer. Credential access paired with network or shell execution is BLOCK.

## Doctor

Already installed skills last week? `skillhold doctor` scans `~/.claude/skills`, `~/.codex/skills`, `~/.config/opencode/skills`, and `./.claude/skills` (or any directories you pass) and reports every verdict.

## GitHub Action

```yaml
- uses: 6afe/skillhold@v1
  with:
    path: .
```

Fails the job on BLOCK (and on REVIEW with `fail-on: review`).

## MCP server

```bash
claude mcp add skillhold -- npx -y skillhold-mcp
```

Exposes one tool, `skillhold_scan`, so your agent can check a skill before recommending it.

## Companion skill

`skills/skillhold/SKILL.md` teaches your agent the rule: *never install a skill or MCP server without running SkillHold first, and show the user the verdict card.*

## Honest limits

- Static rules catch known shapes, not novel attacks. **PASS is not a guarantee** — no scanner can promise zero bypasses. Read the code of anything you install. The adversarial corpus proves coverage of known shapes, not immunity.
- Identity signals are heuristics: a new account can be honest, an old one can be compromised.
- SkillHold scans text; binaries are flagged, not audited.
- No telemetry, no account, no network except the optional GitHub identity lookup in `add`.

## Development

```bash
npm test        # 17 tests incl. 102-case adversarial corpus, zero dependencies, Node >= 18
```

Rules are small and readable in `src/scan.js`. New rule, new popular-skill name, new client directory — all are good first contributions. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © 6afe
