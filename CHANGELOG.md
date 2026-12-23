# Changelog

## 1.2.0 — 2026-12-23
- SARIF 2.1.0 output (`--sarif <file>`) for GitHub code scanning.
- `skillhold rules` lists every detection rule with severity.
- Identity line: **Held until vetted.**

## 1.1.0 — 2026-12-23
- Adversarial synthetic corpus: 102 malicious shapes across languages
  (JS/TS, Python, shell, PowerShell, Ruby, PHP, Perl, Lua, Go, Rust, Java,
  C#), install hooks, MCP configs, prompt injection, hidden/bidi/tag
  unicode, homoglyphs, typosquats, binaries/archives by magic bytes,
  symlinks escaping the package, persistence, destructive, miner,
  keylogger/screenshot, browser-data and wallet shapes — all flagged,
  the large majority BLOCK. 15 benign cases: none blocked.
- Safe decoding layer: base64/hex/escape/char-code/concat/reversed/
  URL-encoded payloads are decoded as text and re-scanned (never executed).
- Cross-file combination rules (credentials+network, shell+network,
  obfuscation+exec, injection+credentials, archive+exec, ...).
- Fewer false positives: defensive documentation, bare doc URLs,
  non-secret env vars, ordinary function declarations.

## 1.0.0 — 2026-12-23
- `scan`: identity + content rules, verdict card, JSON, HTML report, badge.
- `doctor`: scan already-installed skill directories.
- `add`: quarantine clone/copy, GitHub identity lookup, BLOCK refuses,
  REVIEW needs `--force`, hash-pinned install + `skillhold.lock.json`.
- `verify`: detect silent changes to pinned installs.
- GitHub Action, MCP server (`skillhold_scan`), companion skill.
