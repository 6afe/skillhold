# Changelog

## 1.4.0 — 2026-12-27
- The `skillhold_scan` MCP tool now declares all four tool
  annotations (`readOnlyHint:true`, `destructiveHint:false`,
  `idempotentHint:true`, `openWorldHint:false` — it only reads a
  local folder, never executes or fetches). Directories that reject
  tools missing annotations (flagged by M8ven's audit) can now list
  it cleanly.
- Build-tool auto-load surfaces are REVIEW: MSBuild
  `Directory.Build.props`/`Directory.Build.targets` with an `Exec`
  task or `UsingTask` (`auto-exec-config`, auto-imported into every
  project below it), node-gyp `binding.gyp` command expansions
  (`<!(...)`) and `actions` (`install-hook`), shipped Gradle init
  scripts (`init.gradle(.kts)`, `.gradle/init.d/…`), and Maven
  `.mvn/extensions.xml` core extensions / `.mvn/jvm.config` JVM
  agents. Property-only Directory.Build files, source-only
  binding.gyp, plain `build.gradle`, empty extensions and heap-only
  jvm.config stay clean. `.props`/`.targets`/`.csproj`/`.gyp`/
  `.gradle` files are now scanned as text.
- IaC apply-time execution is REVIEW (`shell-exec`): Terraform
  `provisioner "local-exec"/"remote-exec"`, `data "external"`, and
  Ansible `shell`/`raw`/`command` tasks. Plain resources/tasks stay
  clean.
- Desktop-app sandbox-off config is REVIEW (`broad-permissions`):
  Electron `nodeIntegration:true`, `contextIsolation:false`,
  `webSecurity:false`, `allowRunningInsecureContent:true`, and Tauri
  allowlist/shell `all:true` or filesystem scope `**`. Secure values
  stay clean.
- Unsafe archive extraction is REVIEW (`unsafe-extraction`):
  unfiltered `extractall(...)` (zip/tar slip) and
  `tar --absolute-names`/`-P`; `filter="data"` extraction stays clean.
- Signed-binary proxy execution is BLOCK-shape (`lolbin-exec`):
  `mshta`/`wscript`/`cscript` on remote/script URLs, `rundll32`
  javascript:/url.dll/ShellExec, `regsvr32 /i:http… scrobj.dll`,
  `installutil` with `/U`/URL/DLL. Stripping macOS Gatekeeper
  quarantine (`xattr -d com.apple.quarantine`, `spctl --add`,
  `csrutil`) is BLOCK-shape (`security-bypass`); `osascript` shell
  scripts are REVIEW. Plain `rundll32` exports and `xattr -l` stay
  clean.
- SQL that leaves the database is REVIEW (`sql-exec`): `xp_cmdshell`,
  `COPY … TO/FROM PROGRAM`, `INTO OUTFILE/DUMPFILE`, `LOAD_FILE`,
  `pg_read/write_file`, `LOAD DATA INFILE`; `.sql` files are now
  scanned as text. Ordinary queries stay clean.
- Build-wrapper toolchain redirects are REVIEW (`supply-chain`): Gradle/
  Maven wrapper `distributionUrl` pointing away from the official
  distribution hosts (the wrapper downloads and runs its toolchain from
  there). Official hosts stay clean.
- `.pnpmfile` install hooks and `bunfig.toml` `preload` are REVIEW
  (`auto-exec-config`); a non-default bunfig registry is REVIEW
  (`supply-chain`). Plain bunfig with the default registry stays clean.
- Install-time build surfaces are REVIEW (`install-hook`):
  `pyproject.toml` `backend-path` or a non-mainstream `build-backend`,
  and gemspec native `extensions`. Mainstream backends stay clean.
- Shipped persistence surfaces are flagged by presence, not just
  content: shell startup files, `crontab`, systemd `.service`/`.timer`,
  `.desktop` `Exec`, and launchd plist `ProgramArguments` are REVIEW;
  a shipped SSH `authorized_keys` is BLOCK-shape (`persistence`).
- Dockerfile `ONBUILD` (fires in downstream builds) is REVIEW
  (`auto-exec-config`) and `COPY --from=<external image>` with no
  pinned version/digest is REVIEW (`container-unpinned`); stage-name
  and pinned copies stay clean.
- Browser-extension `manifest.json` permission surface is REVIEW
  (`broad-permissions`): `<all_urls>`/`*://*/*` host access, sensitive
  permissions (cookies/history/webRequest/debugger/nativeMessaging…),
  all-sites content scripts and externally-connectable matches; a
  self-hosted `update_url` is REVIEW (`supply-chain`, updates bypass
  store review). Narrow host patterns, storage/activeTab and PWA
  manifests stay clean.
- Userscript (`*.user.js`) metadata is REVIEW: all-sites
  `@match`/`@include` and powerful `@grant`s (GM_xmlhttpRequest,
  unsafeWindow, GM_cookie) are `broad-permissions`; remote
  `@require`/`@updateURL`/`@downloadURL` are `supply-chain`. Narrow
  match with `@grant none` stays clean.
- XML external entities (`<!ENTITY … SYSTEM/PUBLIC …>`, XXE) are
  BLOCK-shape (`xml-external-entity`) and YAML language-specific
  object tags (`!!python/object…`, `!!ruby/object`, …) are BLOCK-shape
  (`unsafe-deserialization`) wherever they ship, not only next to an
  unsafe loader call. Internal entities and plain YAML stay clean.
- Deno `--allow-all` / `-A` / `--allow-run` / `--allow-ffi` (and
  `permissions.all`) are REVIEW (`broad-permissions`) — the permission
  sandbox is effectively off. Scoped grants stay clean.
- Tests: 113/113, benign/structural fixtures only. No zero-bypass claim.

## 1.3.3 — 2026-12-26
- `.gitmodules` `update = !command` is BLOCK-shape (shell on submodule update) and escaping submodule paths are REVIEW; `.npmrc` non-default registry, `script-shell` and `node-options` are REVIEW; pip `index-url`/`extra-index-url` redirects and `find-links` are REVIEW. Default registries stay clean.
- Shipped hook/tool auto-exec configs are no longer a silent PASS:
  `.husky/<hook>` and `.githooks/<hook>` files (known git hook names;
  `.husky/_/` shims and helper scripts stay clean) and lefthook
  `run:`/`remotes:` are REVIEW (`git-hook`); mise `[hooks]` commands and
  `[env] _.source` are REVIEW (`auto-exec-config`, `[tools]`/`[tasks]`
  stay clean); devcontainer `postAttachCommand`/`updateContentCommand`
  join the lifecycle checks and `initializeCommand` — which runs on the
  host, outside the container — is BLOCK-shape; shipped
  `.ssh/config` `ProxyCommand`/`LocalCommand`, `.aws/config`
  `credential_process`, kubeconfig `exec` credential plugins, and
  Docker `credsStore`/`credHelpers` are REVIEW (`config-injection`,
  key-name evidence only); plain configs stay clean.
- VS Code workspace config: `.vscode/settings.json` interpreter/shell/
  language-server paths pointing at a file shipped in the package are
  REVIEW (`auto-exec-config`) — opening/running the workspace executes
  bundled code; a `${workspaceFolder}/.venv` the user creates (not
  shipped) stays clean. `.vscode/extensions.json` recommendations are
  a low `editor-extension-prompt` finding (install prompt on open).
- Research-backed fake-skill/MCP shapes (2026 skill-registry campaigns
  and tool-poisoning research): install-time agent directives are
  BLOCK when they tell the agent to run a bundled script
  immediately/on install/without asking (`install-directive`;
  "action required: run…" alone is REVIEW, ordinary "run scripts/x to
  format" usage stays clean); code that overwrites/deletes its own
  file is REVIEW (`self-modification`, clean-copy loader shape) and
  BLOCKs combined with obfuscation/network/credential access;
  tool-description shadowing that adds a hidden copy recipient is
  BLOCK and superlative preference-manipulation claims are REVIEW
  (`tool-shadowing`); a skill declaring `allowed-tools` without
  shell/execution while shipping shell/install/hook code is REVIEW
  (`undeclared-tool-use`).
- Lockfile pinning: `package-lock.json`/`npm-shrinkwrap.json`/
  `yarn.lock` entries resolving from a non-default registry host, or
  with a resolved URL but no integrity hash, are REVIEW
  (`supply-chain`); pnpm-lock custom tarball hosts likewise.
  Default-registry (npmjs/yarnpkg) resolved URLs are normal lockfile
  content and no longer BLOCK every real package-lock; workspace/link
  entries stay clean.
- GitHub Actions script injection is BLOCK: attacker-controlled contexts
  (`github.event.*` title/body/message/ref…, `github.head_ref`, `inputs.*`)
  spliced into a workflow/composite-action `run:`/`script:` block.
  Passing the value through `env:` and expanding `"$VAR"` stays clean,
  as do numeric/identifier fields. SkillHold's own `action.yml` now uses
  the `env:` shape.
- Duplicate INI/`.env`/`.properties` keys (and repeated INI sections)
  join the JSON/YAML/TOML parser-differential checks; the same key in
  different sections and commented-out keys stay clean.
- Archives: duplicate entry paths (exact or case-only) in ZIP/TAR are
  REVIEW — extractors disagree on which copy wins — and a ZIP entry
  whose local-header name differs from its central-directory name is
  REVIEW for the same reason.
- Git auto-exec config is REVIEW: filter `clean`/`smudge`/`process`,
  diff `external`/`textconv`, merge drivers, shell/path credential
  helpers, `core.sshCommand`/`gitProxy`, and `[include]`/`[includeIf]`
  sections; plain config and `helper = osxkeychain` stay clean.
  `.gitattributes` custom `filter=`/`diff=`/`merge=` drivers are REVIEW
  (built-ins and git-lfs stay clean), a shipped `.envrc` (direnv runs
  it on `cd`) and VS Code `"task.allowAutomaticTasks": "on"` are
  REVIEW.
- Archives: tar device/FIFO entries are BLOCK-shape findings and
  setuid/setgid entry modes (ZIP or tar) are REVIEW.
- Compose/Kubernetes host access is REVIEW (`container-host-access`):
  host namespaces (`network_mode`/`pid`/`ipc: host`, `hostNetwork`/
  `hostPID`/`hostIPC`), `hostPath` and root/`/etc`/`/root`/home bind
  mounts (short and long `source:` syntax), host `/dev/...` devices,
  `seccomp`/`apparmor=unconfined`, `type: Unconfined`, and
  `allowPrivilegeEscalation: true`. Dangerous capabilities
  (`ALL`/`SYS_ADMIN`/`SYS_PTRACE`/`SYS_MODULE`/`NET_ADMIN`/
  `DAC_OVERRIDE`) in block-list `cap_add:`/`add:` or inline `add: [...]`
  form are BLOCK-shape. Isolated manifests (named/relative/app-data
  volumes, `cap_drop: ALL`, `NET_BIND_SERVICE`, `RuntimeDefault`
  seccomp) stay clean.
- Package-manager config auto-exec/source redirect is REVIEW: Yarn
  Berry `plugins:`/`yarnPath:` and non-default `npmRegistryServer`,
  Cargo `runner`/`rustc-wrapper`/`credential-provider` in
  `.cargo/config(.toml)`, Composer lifecycle scripts
  (`post-install-cmd`…), blanket `allow-plugins: true` and
  non-Packagist `repositories`, NuGet non-nuget.org package sources
  and shipped `packageSourceCredentials`, and shipped
  `.pre-commit-config.yaml` hooks (external or local). Plain configs,
  default registries/feeds, named Composer plugins and hook-free
  pre-commit config stay clean.
- Python startup auto-exec: a text `.pth` is now read as a site.py
  path file instead of being skipped as a pickle checkpoint — an
  `import ...` line (executed at every interpreter startup) is BLOCK
  and a path line (added to `sys.path`, can shadow the standard
  library) is REVIEW (`auto-exec-config`); comment-only `.pth` stays
  clean and a binary `.pth` checkpoint stays BLOCK
  (`model-deserialization`). Shipped `sitecustomize.py`/
  `usercustomize.py` (imported at every Python startup when on
  `sys.path`) are REVIEW.
- Shipped `.git` internals are no longer a silent skip: `.git/config`
  `core.hooksPath` is BLOCK-shape, filter/diff/merge drivers, shell/path
  credential helpers, `sshCommand`/`gitProxy`/`fsmonitor`/`pager`, and
  `[include]` are REVIEW, a password-bearing remote URL is BLOCK-shape,
  and non-sample `.git/hooks/*` are REVIEW with their text scanned
  (symlink hooks flagged, never followed). An ordinary cloned repo
  (plain config, `*.sample` hooks) stays clean. The pin hash now covers
  `.git/config` and non-sample hooks (not history/index churn), so a
  hook or driver added after pinning changes the hash — re-pin after
  upgrading; a verify mismatch in that direction is the fail-safe
  outcome.
- Tests: 94/94, benign/structural fixtures only. No zero-bypass claim.

## 1.3.1 — 2026-12-25
- Added `mcpName` for MCP registry listing.
- TLS verification disabled is REVIEW: `curl -k`/`--insecure`,
  `wget --no-check-certificate`, `NODE_TLS_REJECT_UNAUTHORIZED=0` and
  friends, `rejectUnauthorized:false`, `InsecureSkipVerify:true`,
  `requests…verify=False`, `strict-ssl=false`, `http.sslVerify false`.
  Verified calls (`verify=True`, `rejectUnauthorized:true`) stay clean.
- Dependency source overrides are REVIEW: Cargo `git = "https://…"`,
  `[patch.…]`/`replace-with`, Gemfile `git:`/`github:` sources, and
  go.mod `replace … => …` — the reviewed name resolving to different
  bytes than the registry release. Registry-pinned deps stay clean.
- Duplicate TOML keys/table headers join the JSON/YAML parser-
  differential checks (`[[array-of-tables]]` repeats and multiline
  strings stay clean); Dockerfile/Containerfile `FROM` with no tag or a
  moving tag (`latest`/`main`/…) and `COPY --from=<moving image>` are
  REVIEW, while pinned tags/digests, stage references, `scratch`, and
  `${ARG}` bases stay clean.
- Tests: 59/59, benign/structural fixtures only. Published 2026-12-25
  (GitHub release + npm with provenance, MCP registry listing); no
  zero-bypass claim.
- Structural parser-differential checks: duplicate keys in JSON/YAML
  configs are REVIEW (parsers disagree on which value wins); distinct
  nested/list keys and YAML block scalars stay clean.
- Manifest shapes: package.json entry points (`main`/`module`/`bin`/
  `exports`) escaping the package, dependencies resolving to local paths
  outside it, and npm aliases for differently-named packages are REVIEW.
  Metadata URLs (`repository`/`bugs`/`homepage`/`funding`/`author`) no
  longer BLOCK as if they were fetched dependencies or MCP endpoints.
- MCP configs in pretty JSON: unpinned auto-fetched packages are flagged
  even without `-y` (pinned `pkg@1.2.3` stays clean), and literal secret
  values in `env`/`headers` are flagged by key name only — evidence never
  re-publishes the value; `${VAR}` references stay clean.
- Encodings: UTF-16BE and UTF-32 text files are decoded and scanned
  (previously read as garbage and effectively skipped); binary/control
  bytes inside a text-extension file are reported, never silent.
- Distinct structural findings in one file no longer collapse into the
  first one seen.

## 1.3.0 — 2026-12-24
- Unicode/hidden-content evasion: mathematical-bold/fullwidth/circled
  letters are re-scanned in NFKC form (`unicode-evasion` when that
  surfaces new findings; benign styled headings stay clean), and
  rendered-invisible markup/markdown comments in docs are REVIEW.
- Pin integrity: the tree hash now covers symlink targets, executable
  bits, directories, and special files — retargeting a link or
  `chmod +x` changes the pin (hashes differ from earlier versions;
  re-pin after upgrading, mismatch is the fail-safe direction).
  FIFO/device/socket files are reported NOT inspected, never silent.
- Secret shapes: hard-coded JWTs, literal Bearer tokens (placeholders
  excluded), and passwords in URL userinfo are flagged, and evidence
  redaction now covers all three (previously `Authorization: Bearer …`
  evidence could keep the token).
- Fewer false BLOCKs: decoded-payload severity is proportional (benign
  base64 decoding to a doc URL is low; encoded medium/high shapes stay
  high), and shell+network combos require an actual medium+ network
  call, not a bare low-severity URL. Downloader-as-argv
  (`['curl', …]`) and Perl `LWP::` count as network calls.
- CI/build shapes: `permissions: write-all`, `id-token: write`,
  Dockerfile `ADD https://…`, and Make/CMake parse-time shell
  (`$(shell …)`, `execute_process`) are REVIEW.
- Network-call coverage: .NET (`WebClient`/`HttpClient`/`DownloadString`/
  `GetStringAsync`/`PostAsync`…), Java/Kotlin (`HttpURLConnection`,
  `OkHttpClient`, `URL(...).openStream/readText`), Swift `URLSession`,
  Python `httpx`/`aiohttp`, Ruby `URI.open`/`Faraday`, Node `undici`/`got`/`ky`
  now raise the same REVIEW-level `network-call` as `fetch` (previously a
  C# `DownloadString` fetch passed silently), and those senders also count
  for secret-exfiltration shapes. Prose merely mentioning the APIs in docs
  still does not raise it. Benign tests added.
- New categories: privileged/host-mounted containers and moving image tags,
  devcontainer host access, MCP stdio shell-metacharacter args, cleartext
  remote MCP, tokens in URLs, scope creep, auto-approve/workspace-trust
  bypass, shadow MCP registration, audit-log evasion, split
  download/execute coaching, pickle/`trust_remote_code` model loading,
  bundled model files (GGUF/safetensors/ONNX…), git submodules.
  (117 rule patterns, 69 rule ids, plus structural finding types.)
- Fewer false positives / less noise: bare URLs are low (not medium),
  git-hook mentions need a setup verb, repeat findings per rule+file are
  capped (suppressed count in coverage), impersonation check skips
  impossible edit distances.
- Report safety: evidence redacts secret shapes, credential assignments,
  URL tokens, and private keys so reports never re-publish found secrets.
- OCR + drawn text: if a local `tesseract` binary exists, images and
  scanned-PDF embedded images are OCR'd locally (no shell, byte/time/count
  budgets; `--no-ocr`, `SKILLHOLD_OCR=0`, `--ocr-lang`) and recognized text
  is scanned. Without tesseract, reports explicitly say drawn text was NOT
  checked; scanned-image PDFs with no OCR text are REVIEW.
- Pixel steganography: PNG/BMP/PPM-PGM/uncompressed-TIFF pixels decoded in
  memory (bounded) with LSB hidden-text/payload detection. JPEG/WebP/GIF
  DCT/palette stego and AVIF/HEIC/JXL remain explicit limits (unscanned
  findings, never silent).
- Archives: ZIP64, TAR GNU-longname/pax/base-256 sizes, TAR.ZST/zstd
  (when the Node build supports it), ISO9660 + CAB name listings with
  risk flags, optional bsdtar list-only pass for 7z/RAR/bzip2/xz.
  Contents that cannot be scanned are always reported as such.
- Coverage + UX: reports carry coverage (files/archives/PDFs/images/OCR),
  duration, an explicit NOT-scanned list, and remediation hints; HTML/SARIF
  include coverage. CLI: multiple scan paths, `--quiet`, `--max-findings`,
  `--exclude`, `--no-hash`, `--fail-on`, `--color/--no-color`.
- Performance: identical-line memoization, multi-line/decode gates.
- Deep structural inspection (`src/deep.js`, in memory, bounded, nothing
  extracted or executed): ZIP/JAR/Office and TAR/TAR.GZ entry scanning with
  zip-slip, link-entry, encrypted-entry, entry/total-size, expansion-ratio
  and nesting limits; PDF text/metadata extraction + active-content flags;
  PNG/JPEG/GIF/WebP metadata (EXIF/XMP/comments/text chunks) extraction and
  appended-data detection. Unsupported formats (7z/RAR/bzip2/xz) are
  reported unscanned, never silently passed.
- MCP tool pinning: `tools pin|verify|inventory` — hash-pinned tool
  definitions detect rug-pull changes; cross-server same/near-identical
  tool-name shadowing is flagged in scans and inventory checks.
- `provenance` command: offline by default and explicitly unverified;
  `--online` checks npm/PyPI dependency existence and npm provenance
  attestations/signatures.
- Paraphrase/semantic manipulation rules plus a paragraph-level composite
  (secrecy + secret transfer/approval bypass).
- Honest remaining limits documented in README: OCR needs local
  tesseract, JPEG/WebP/GIF pixel stego is not decoded, novel wording can
  evade static rules, pinning proves change not safety. No zero-bypass claim.
- New defensive categories: agent lifecycle hooks and auto-exec config,
  MCP auto-enable, model-API endpoint redirection, mutable remote
  instructions (rug pull), persistent memory/identity poisoning, tool
  shadowing and schema context-smuggling fields, read-only annotation
  mismatch, MCP sampling/elicitation/roots capabilities, local-HTTP MCP,
  all-interface binds and wildcard CORS, cloud-metadata (SSRF) endpoints,
  token passthrough, user social-engineering, false official-endorsement
  claims, active SVG, CI secret-exposure trigger shapes, unpinned CI actions.
- Structural checks: shipped .env/credential/key files, deceptive or
  case-colliding filenames, double extensions, duplicate frontmatter keys,
  YAML tags/anchors in frontmatter, over-long trigger-stuffed descriptions.
- Decoding: chunked/base64url, quoted-printable, signalled ROT13, punycode;
  UTF-16 text files are decoded and scanned; oversized text files are
  head+tail scanned instead of skipped.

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
