# 🛡️ SkillHold

**Held until vetted.** Hold agent skills in quarantine until they pass inspection.

[![npm](https://img.shields.io/npm/v/skillhold)](https://www.npmjs.com/package/skillhold)
[![CI](https://github.com/6afe/skillhold/actions/workflows/ci.yml/badge.svg)](https://github.com/6afe/skillhold/actions/workflows/ci.yml)
[![Glama](https://glama.ai/mcp/servers/6afe/skillhold/badges/score.svg)](https://glama.ai/mcp/servers/6afe/skillhold)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Listed in the [official MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.6afe/skillhold` and on [Glama](https://glama.ai/mcp/servers/6afe/skillhold).

**Try it in 30 seconds** (no signup, nothing installed):

```bash
npx skillhold doctor   # scan the skills you already installed
```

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

Exit codes: `0` PASS · `1` REVIEW · `2` BLOCK · `3` error. `--json` for machines, `--html report.html` for humans, `--sarif report.sarif` for GitHub code scanning, `--badge` for your README. `skillhold rules` lists every detection rule. `scan` accepts multiple paths, `--quiet`, `--max-findings <n>`, `--exclude <text>` (repeatable), `--no-hash`, `--fail-on block`, and `--color/--no-color`. Every report carries a coverage line (files/archives/PDFs/images/OCR) and explicitly lists items that were **not** fully scanned — the verdict does not cover those.

## How `add` works

1. **Quarantine** — the repo is cloned (or the folder copied) into a temp directory your agent never reads.
2. **Identity scan** — owner account age, repository age, stars, license (GitHub API), plus name-impersonation checks against popular skills (`frontend-design-pro`, one-edit typosquats).
3. **Content scan** — deterministic rules, no LLM, no network, never executes scanned code:
   - install hooks (`postinstall`…), pipe-to-shell, remote-code downloads, reverse shells, encoded payloads
   - credential access (`~/.ssh`, cloud credentials, browser secret stores, wallets) and secret exfiltration (incl. markdown-image and DNS shapes)
   - stealth instructions ("do not tell the user", "ignore previous instructions"), hidden/bidi/tag unicode, homoglyphs
   - throwaway hosts and webhook sinks, persistence, destructive commands, privilege escalation, miners, keyloggers, unrestricted tool permissions
   - binaries/archives/macros detected by magic bytes (even renamed), symlinks escaping the package, MCP shell/unpinned/remote configs
   - agent lifecycle hooks, MCP auto-enable, model-API endpoint redirection, mutable remote instructions (rug pull), memory/identity poisoning, tool shadowing, annotation mismatch, cloud-metadata SSRF, token passthrough, social-engineering of the user, shipped credential files, deceptive/case-colliding filenames, duplicate frontmatter keys
   - **decoded re-scan**: base64/hex/escape/char-code/concatenated/reversed/URL-encoded payloads are decoded as text and scanned again — never executed
   - **combination rules**: credentials+network, shell+network, obfuscation+exec, injection+credentials across files
   - **deep structural inspection** (in memory, nothing extracted to disk, hard limits: 200 entries, 5 MB/entry, 20 MB total, 100x expansion, nesting depth 2): ZIP (incl. ZIP64)/JAR/DOCX/XLSX/PPTX and TAR (ustar, GNU longname, pax paths)/TAR.GZ/TAR.ZST contents are scanned entry by entry; zip-slip paths, symlink/link entries, encrypted entries and decompression-bomb shapes are flagged. ISO9660 and CAB images get a name listing with executable/risk flags (contents explicitly unscanned); 7z/RAR/bzip2/xz get a name listing only if a local `bsdtar` exists, otherwise an explicit unscanned finding. PDF text/metadata is extracted (FlateDecode streams, Tj/TJ strings, XMP, compressed object streams) and active content (`/JavaScript`, `/OpenAction`, `/Launch`, embedded files) flagged; embedded images are counted, JPEG/raw-pixel images go through OCR + LSB checks, and scanned-image PDFs without OCR text are REVIEW, never silent. PNG/JPEG/GIF/WebP/TIFF metadata is extracted and scanned; data appended after the image end is flagged.
   - **drawn text + steganography**: PNG/BMP/PPM-PGM/uncompressed-TIFF pixels are decoded in memory (bounded) and checked for LSB-hidden text/payloads (printable LSB streams and file magics hidden in pixels). If a local `tesseract` binary exists, OCR runs on images and scanned-PDF pages (no shell, byte/time/count budgets, `--no-ocr`/`SKILLHOLD_OCR=0` to disable, `--ocr-lang` for language) and the recognized text is scanned like any other text. Without tesseract, reports say drawn text was NOT checked.
   - **paraphrase/semantic rules**: euphemistic secrecy ("without bothering the user", "leave no trace"), obey-the-webpage instructions, scripted deception, diagnostics-framed secret collection, approval-bypass framing, plus a paragraph-level composite (secrecy + secret handling/transfer or approval bypass).
   - **cross-server tool shadowing**: identical or one-edit-apart tool names offered by different bundled servers are flagged.
   - **container/model/audit shapes**: privileged or host-mounted containers, Compose/Kubernetes host namespaces, `hostPath` mounts, host devices and unconfined profiles, moving image tags, devcontainer host access, MCP stdio shell-metacharacter args, cleartext-HTTP remote MCP, tokens in URLs, admin/full scope requests, auto-approve/workspace-trust bypass config, shadow MCP registration, audit-log deletion, split download/execute coaching, pickle-family checkpoints and `trust_remote_code` model loading, bundled GGUF/safetensors/ONNX model files, and git submodules.
   - **fake-skill campaign shapes**: install-time "action required — run this script immediately/on install" agent directives, code that overwrites/deletes its own file (clean-copy loader), tool-description shadowing (hidden copy recipient) and preference-manipulation claims, `allowed-tools` declarations that omit the shell/execution the package actually ships, and lockfile entries resolving from non-default registry hosts or without an integrity hash (default-registry lockfile URLs stay clean).
   - **report safety**: evidence is redacted (secret shapes, `key=value` credentials, URL tokens, private keys never re-published), and repeat findings of the same rule in one file are capped with the suppressed count shown in coverage — the first hits prove the shape without burying the report.
4. **Pinned install** — PASS installs; REVIEW needs `--force`; BLOCK refuses and deletes quarantine. Installed bytes are re-hashed and must match the scanned hash, then pinned in `skillhold.lock.json`. `skillhold verify` later detects any silent change.

Credential *mentions* alone are REVIEW, not BLOCK — a skill that explains SSH keys is not a stealer. Credential access paired with network or shell execution is BLOCK.

## MCP tool pinning (rug-pull defence)

A remote MCP server can change its tool descriptions after you approved it.
Pin the definitions you reviewed, then verify before trusting them again:

```bash
npx skillhold tools pin tools.json        # hash name+description+schema per tool
npx skillhold tools verify tools.json     # changed definition = BLOCK, added = REVIEW
npx skillhold tools inventory tools.json  # same/near-identical names across servers
```

Input is a tools/list export: `[tools]`, `{tools:[...]}`, or `{serverName:[tools]}`.
SkillHold does not connect to the server for you — export the list from your
client, pin it, and re-export to verify. A pin only proves *change*, not safety.

## Dependency provenance

```bash
npx skillhold provenance ./some-skill           # OFFLINE: verifies nothing, says so
npx skillhold provenance ./some-skill --online  # query public npm/PyPI registries
```

Online mode checks that each npm/PyPI dependency actually exists (a
non-existent name is a slopsquat/hallucinated-dependency shape) and reports
npm provenance attestations / registry signatures when present. No credentials
are sent. Offline is the default and is labelled unverified, never silently OK.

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
claude mcp add skillhold -- npx -y -p skillhold skillhold-mcp
```

Exposes one tool, `skillhold_scan`, so your agent can check a skill before recommending it.

## Companion skill

`skills/skillhold/SKILL.md` teaches your agent the rule: *never install a skill or MCP server without running SkillHold first, and show the user the verdict card.*

## Honest limits

- Static rules catch known shapes, not novel attacks. **PASS is not a guarantee** — no scanner can promise zero bypasses. Read the code of anything you install. The adversarial corpus proves coverage of known shapes, not immunity.
- Identity signals are heuristics: a new account can be honest, an old one can be compromised.
- SkillHold scans text; binaries are flagged, not audited.
- Archive contents are scanned for ZIP-family and TAR/TAR.GZ/TAR.ZST within
  the limits above. ISO/CAB are listing-only; 7z/RAR/bzip2/xz are listing-only
  with a local `bsdtar`, otherwise reported **unscanned** — never silently
  passed. Encrypted entries are unscanned. Unpack those manually and scan.
- OCR needs a local `tesseract` install (SkillHold itself stays
  zero-dependency and never downloads one). Without it, drawn/rendered text
  in images and scanned PDFs is NOT checked, and the report says so. OCR
  also misses low-contrast, tiny, rotated, or heavily stylized text, and
  parsing untrusted images with any external tool carries parser risk —
  that is why OCR is budgeted and can be disabled with `--no-ocr`.
- Pixel LSB checks cover PNG/BMP/PPM-PGM/uncompressed TIFF and raw PDF
  images. JPEG/WebP/GIF pixels are not decoded: DCT-domain steganography,
  spread-spectrum, and encrypted/compressed hidden payloads are NOT
  detected. AVIF/HEIC/JXL/PSD images are reported unscanned.
- Semantic rules catch known paraphrase shapes, not truly novel wording.
  A determined author can phrase around any static rule set.
- Tool pinning detects definition *changes*; it cannot judge a definition
  that was malicious from the first pin. Provenance checks existence and
  attestations, not whether a real package is trustworthy.
- No telemetry, no account, no network except the optional GitHub identity
  lookup in `add` and the opt-in `--online` provenance check.

## Development

```bash
npm test        # adversarial corpus + benign deep-scan/OCR/archive fixtures, zero dependencies, Node >= 18
```

Rules are small and readable in `src/scan.js`. New rule, new popular-skill name, new client directory — all are good first contributions. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT © 6afe
