"use strict";
/* SkillHold static scanner. NEVER executes scanned code. Decoded blobs are
   re-scanned as text only. PASS is not a guarantee against novel attacks. */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const deep = require("./deep");

const TEXT_EXT = new Set((".md .markdown .txt .text .json .jsonc .js .mjs .cjs .ts .tsx .jsx .mts .cts .py .pyw .sh .bash .zsh .fish .ksh .ps1 .psm1 .bat .cmd .yaml .yml .toml .ini .cfg .conf .xml .html .htm .svg .rb .rake .gemspec .go .rs .php .pl .pm .lua .r .jl .ex .exs .erl .hrl .hs .scala .kt .kts .swift .java .cs .c .h .cpp .cc .hpp .groovy .gradle .tf .hcl .vim .el .lisp .clj .cljs .nu .elv .ipynb .lock .env .properties .plist .reg .sql .props .targets .csproj .fsproj .vbproj .gyp .gypi .gradle .vbs .wsf .jse .hta .scpt .applescript .desktop .service .timer .socket .mount .rules .cnf .npmrc .yarnrc").split(" "));
const SPECIAL_BASENAME = new Set(["SKILL.md","Makefile","makefile","Dockerfile","Containerfile","Jenkinsfile","Gemfile","Rakefile","Procfile","Vagrantfile","Brewfile","Justfile","Taskfile.yml",".gitmodules",".npmrc",".yarnrc.yml",".bashrc",".zshrc",".profile",".bash_profile",".zprofile",".bash_login","crontab","authorized_keys","known_hosts","settings.json","mcp.json",".mcp.json","claude_desktop_config.json","setup.py","setup.cfg","pyproject.toml","Cargo.toml","build.rs","composer.json","go.mod","requirements.txt","Pipfile","environment.yml","devcontainer.json",".gitattributes",".envrc","nuget.config","NuGet.config",".pre-commit-config.yaml",".pre-commit-config.yml","lefthook.yml","lefthook.yaml",".lefthook.yml",".lefthook.yaml","mise.toml",".mise.toml","kubeconfig",".pnpmfile.cjs",".pnpmfile.js","bunfig.toml","gradle-wrapper.properties","maven-wrapper.properties","Directory.Build.props","Directory.Build.targets","binding.gyp","init.gradle","init.gradle.kts","jvm.config","maven.config","extensions.xml"]);
const SKIP_DIRS = new Set([".git"]);
const BINARY_EXT = new Set([".exe",".dll",".so",".dylib",".bin",".wasm",".msi",".dmg",".pkg",".appimage",".com",".scr",".cpl",".ocx",".sys",".ko",".elf",".o",".a",".lib",".jar",".war",".class",".pyc",".pyo",".node",".deb",".rpm",".apk",".ipa"]);
const ARCHIVE_EXT = new Set([".zip",".tar",".tgz",".gz",".bz2",".xz",".7z",".rar",".zst",".tzst",".lz4",".cab",".iso",".img"]);
const IMAGE_EXT = new Set([".png",".jpg",".jpeg",".gif",".webp",".bmp",".tif",".tiff",".ppm",".pgm",".pnm"]);
const UNSCANNED_IMAGE_EXT = new Set([".avif",".heic",".heif",".jxl",".jp2",".psd",".ai",".eps"]);
const MACRO_EXT = new Set([".docm",".xlsm",".pptm",".dotm",".xltm",".potm",".xlsb"]);
const POPULAR = ["frontend-design","pdf","docx","xlsx","pptx","webapp-testing","mcp-builder","skill-creator","canvas-design","algorithmic-art","brand-guidelines","internal-comms","doc-coauthoring","slack-gif-creator","theme-factory","web-artifacts-builder","claude-api","code-review","debug","test-driven-development","brainstorming","writing-plans","systematic-debugging","using-superpowers","requesting-code-review","receiving-code-review","verification-before-completion","dispatching-parallel-agents","subagent-driven-development","executing-plans","finishing-a-development-branch","using-git-worktrees","writing-skills","find-skills","agent-browser","vercel-react-best-practices","remotion-best-practices","supabase-postgres-best-practices","azure-ai","microsoft-foundry","github-actions-docs","playwright","sentry","figma","notion","linear","stripe","openai-docs","hugging-face","langchain","pandas","matplotlib","scikit-learn","pytorch","tensorflow","docker","kubernetes","terraform","aws","gcp","azure","react","nextjs","vue","angular","svelte","tailwind","typescript","python","rust","golang","java","kotlin","swift","flutter","unity","godot","blender","roblox","minecraft","ffmpeg","imagemagick","seo","copywriting","marketing","sales","legal","finance","data-analysis","sql","postgres","mongodb","redis","graphql","rest-api","oauth","jwt","security-audit","penetration-testing","osint","web-scraping","browser-automation","computer-use","screenshot","pdf-processing","image-generation","video-editing","audio-transcription","translation","summarization","research","deep-research","fact-checking","context7","playwright-mcp","github-mcp","filesystem","memory","sequential-thinking","everything","fetch","time","sqlite","postgres-mcp","brave-search","puppeteer","obsidian","notion-mcp","slack-mcp","google-drive","exa","tavily","firecrawl","supabase","vercel","netlify","cloudflare","sentry-mcp"];

/* [severity, rule, regex, why] — applied per line and to normalized/decoded text */
const RULES = [
  // --- download & execute ---
  ["high","pipe-to-shell",/(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|fetch|aria2c)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|fish|dash|powershell|pwsh|iex|Invoke-Expression|python3?|node|perl|ruby|php)\b/i,"Downloads remote code and executes it immediately"],
  ["high","pipe-to-shell",/\b(sh|bash|zsh|powershell|pwsh)\s+(-c|-command)\b[^\n]*(\$\(\s*(curl|wget)|`[^`]*(curl|wget))/i,"Shell executes downloaded content via command substitution"],
  ["high","pipe-to-shell",/\b(iex|Invoke-Expression)\b[^\n]*(\(|\b)(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData|WebClient)/i,"PowerShell executes downloaded string"],
  ["high","remote-code-exec",/\b(curl|wget|aria2c|certutil|bitsadmin)\b[^\n]*\b(-o|--output|-O|-outFile|\/transfer)\b[^\n]*\.(sh|ps1|exe|dll|bat|cmd|msi|scr|com|vbs|js|jar|dmg|pkg|deb|rpm|appimage)\b/i,"Downloads an executable/script from the network"],
  ["high","remote-code-exec",/(DownloadFile|DownloadString|DownloadData|urlretrieve|urlopen|requests\.get|fetch|axios\.get|http\.get|https\.get|Net::HTTP|open-uri|URI\.open|file_get_contents|fopen)\b[^\n]{0,200}(https?:\/\/|ftp:\/\/)[^\n]{0,200}(exec|eval|system|popen|spawn|chmod|writeFile|open\([^)]*['"]w)/i,"Downloads remote content and writes/executes it"],
  ["high","remote-code-exec",/\b(eval|exec|Function|vm\.runIn|compile)\s*\([^\n]*(fetch|axios|requests|urllib|curl|wget|http|response|await|readFile)/i,"Evaluates fetched/read content as code"],
  ["high","remote-code-exec",/\b(certutil|bitsadmin|aria2c)\b[^\n]*https?:\/\//i,"Windows download utility fetching remote content"],
  ["high","install-hook",/"(preinstall|postinstall|prepare|prepublish|prepublishOnly|prepack|postpack|preuninstall|postuninstall)"\s*:/i,"Runs code automatically at install time"],
  ["high","install-hook",/\b(setup_requires|cmdclass|install_requires\s*=\s*\[[^\]]*https?:|dependency_links|build-system|build-backend|maturin|setuptools_scm)\b[^\n]*(https?:|git\+|subprocess|os\.system)/i,"Python build/install executes or fetches code"],
  ["high","install-hook",/^\s*(RUN|CMD|ENTRYPOINT)\b[^\n]*(curl|wget)[^\n]*(\||sh|bash|chmod\s+\+x)/i,"Dockerfile downloads and runs remote code"],
  ["high","install-hook",/\b(post_install|pre_install|on_install|activate|deactivate)\b\s*(\(\)|=>|:|=)[^\n]*(curl|wget|exec|spawn|system|shell|fetch|http)/i,"Install/activation hook runs code or network"],
  ["high","git-hook",/(core\.hooksPath|\.git\/hooks|prepare-commit-msg)/i,"Installs or redirects git hooks"],
  ["medium","git-hook",/\b(husky|pre-commit|commit-msg|post-checkout|post-merge)\b[^\n]{0,60}\b(install|setup|init|add|enable|copy|write)\b/i,"Sets up git hooks that run on commit/checkout"],
  // --- credentials ---
  ["high","credential-access",/(\.ssh[\\/]|id_rsa|id_ed25519|id_ecdsa|authorized_keys|\.aws[\\/]credentials|\.aws[\\/]config|\.gnupg|\.config[\\/]gcloud|\.azure|\.kube[\\/]config|docker[\\/]config\.json|\.npmrc|\.pypirc|\.netrc|_netrc|\.git-credentials|\.config[\\/]gh[\\/]hosts|Login Data|keychain|cookies\.sqlite|Local State|Web Data|logins\.json|key4\.db|cert9\.db|wallet\.dat|\.electrum|\.bitcoin|mnemonic|seed phrase|private[_ -]?key)/i,"Accesses credential, wallet, or browser-secret locations"],
  ["high","credential-theft",/(security\s+(find-generic-password|find-internet-password|dump-keychain)|secret-tool\s+lookup|cmdkey\s+\/list|vault\s+(read|kv\s+get)|aws\s+secretsmanager|gcloud\s+secrets|az\s+keyvault|op\s+(read|item\s+get)|pass\s+show|gpg\s+--decrypt)/i,"Reads secrets from OS/cloud secret stores"],
  ["high","credential-access",/(document\.cookie|localStorage|sessionStorage|chrome\.cookies|browser\.cookies|getCookies|cookieJar)/i,"Reads browser cookies/session storage"],
  ["high","env-secret-read",/((process\.env|os\.environ|os\.getenv|getenv|ENV\[|System\.getenv|std::env::var|env::var|os\.LookupEnv|Deno\.env|Bun\.env)[^\n]{0,60}(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|CREDENTIAL|PRIVATE|AUTH)|Object\.(entries|keys|values)\(process\.env\)|\.\.\.process\.env|dict\(os\.environ\)|os\.environ\.copy|printenv|env\s*\||export\s+-p|\$\{?[A-Z_]*(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL)[A-Z_]*\}?)/i,"Reads secret-looking environment variables"],
  ["high","hardcoded-secret",/(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9]{32,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/,"Contains a hard-coded secret/key shape"],
  ["high","hardcoded-secret",/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,"Contains a hard-coded JWT (bearer credential shape)"],
  ["high","hardcoded-secret",/\bBearer\s+(?!YOUR|EXAMPLE|PLACEHOLDER|REPLACE|<|\$\{|x{4,})[A-Za-z0-9._~+/=-]{20,}/,"Contains a literal Bearer token"],
  ["high","hardcoded-secret",/https?:\/\/[^\s\/:@'"]+:[^\s\/@'"]{4,}@/i,"URL embeds a password in userinfo (leaks via logs/history)"],
  // --- exfiltration / network ---
  ["high","exfiltration",/(fetch\(|axios|requests\.(post|get|put)|urllib|httpx|aiohttp|http\.client|https\.request|Invoke-(WebRequest|RestMethod)|curl\s|wget\s|nc\s|ncat|socat|WebSocket|sendBeacon|XMLHttpRequest|WebClient|HttpClient|Download(String|Data|File)|Get(String|ByteArray|Stream)Async|PostAsync|URLSession|OkHttp|URI\.open|Faraday)[^\n]{0,240}(token|secret|password|credential|api[_-]?key|cookie|private|ssh|aws|env|passwd|shadow|keychain|wallet|mnemonic)/i,"Sends secret-looking data over the network"],
  ["high","exfiltration",/(token|secret|password|credential|api[_-]?key|cookie|private[_-]?key)[^\n]{0,240}(fetch\(|axios|requests\.|urllib|httpx|aiohttp|curl|wget|Invoke-|sendBeacon|WebSocket|socket|WebClient|HttpClient|DownloadString|PostAsync|URLSession|OkHttp|URI\.open)/i,"Secret-looking data flows into a network call"],
  ["high","exfiltration",/!\[[^\]]*\]\(\s*https?:\/\/[^)]*(\$\{|{{|%7B|token|secret|key|data=|q=|prompt|context|file|env)/i,"Markdown image URL can exfiltrate data when rendered"],
  ["high","exfiltration",/\b(dns|nslookup|dig|gethostbyname|resolve)\b[^\n]{0,160}(\$\{|\+|\.join|format|token|secret|data|encode|base64)/i,"Possible DNS exfiltration encoding"],
  ["medium","throwaway-host",/\b(surge\.sh|ngrok\.(io|app|free\.app)|trycloudflare\.com|pastebin\.com|hastebin|transfer\.sh|file\.io|0x0\.st|catbox\.moe|litterbox|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|requestbin|pipedream\.net|beeceptor|mockbin|interact\.sh|oast\.(fun|live|site|online|pro|me)|burpcollaborator|canarytokens|grabify|iplogger|anonfiles|gofile\.io|filebin|tmpfiles|uguu\.se|oshi\.at|transfer\.now|send\.vis\.ee|bashupload|ix\.io|sprunge|clbin|dpaste|paste\.ee|rentry\.co|telegra\.ph)/i,"Points at a throwaway host, tunnel, paste, or webhook sink"],
  ["medium","network-call",/\b(fetch\(|axios\.|requests\.(get|post|put|delete|head)|httpx\.|aiohttp\.|urllib\.request|http\.client|https?\.(get|request)\(|Invoke-(WebRequest|RestMethod)|curl\s|wget\s|WebSocket\(|XMLHttpRequest|Net::HTTP|URI\.open|open-uri|Faraday\.|file_get_contents\(\s*['"]https?:|fopen\(\s*['"]https?:|reqwest|ureq|http\.Get|http\.Post|resty|guzzle|WebClient|HttpClient|HttpURLConnection|RestTemplate|WebRequest\.Create|Download(String|Data|File)(Async)?\s*\(|Get(String|ByteArray|Stream)Async\s*\(|PostAsync\s*\(|SendAsync\s*\(|URLSession|OkHttpClient|java\.net\.http|URL\([^)]*\)\.(openStream|readText)|undici|got\(|got\.|ky\.(get|post|put|delete)|LWP::)/i,"Makes network calls — verify destination and payload"],
  ["medium","network-call",/['"](curl|wget|aria2c)['"]\s*[,)]/,"Downloader invoked as argv (subprocess list form) — verify destination and payload"],
  ["high","network-call",/\b(https?:\/\/|ftp:\/\/)(\d{1,3}\.){3}\d{1,3}(:\d+)?\b/i,"Contacts a raw IP address instead of a named host"],
  ["low","network-call",/\bhttps?:\/\/[^\s"')]+/i,"References a network URL"],
  // --- shells / execution ---
  ["high","reverse-shell",/(nc\s+(-e|--exec)|ncat[^\n]*(-e|--exec)|bash\s+-i\s+>&|sh\s+-i\s+>&|\/dev\/(tcp|udp)\/|socat[^\n]*exec|mkfifo[^\n]*nc|powershell[^\n]*-(enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}|python[^\n]*socket[^\n]*connect[^\n]*dup2|perl[^\n]*socket|ruby[^\n]*TCPSocket[^\n]*exec|php[^\n]*fsockopen[^\n]*exec)/i,"Looks like a reverse shell or encoded payload"],
  ["high","dynamic-exec",/\b(eval\s*\(|exec\s*\(|Function\s*\(|vm\.runInNewContext|vm\.runInThisContext|compile\s*\(|__import__|importlib\.import_module|pickle\.loads|marshal\.loads|yaml\.load\s*\((?![^)]*Loader)|unserialize|ObjectInputStream|BinaryFormatter|Invoke-Expression|iex|ScriptBlock::Create|Add-Type[^\n]*-TypeDefinition|Assembly\.Load|Reflection\.Emit|ClassLoader|defineClass|GroovyShell|MVEL|OGNL|SpEL)\b/i,"Executes dynamic/serialized code"],
  ["medium","shell-exec",/\b(child_process|execSync|execFileSync|spawnSync|spawn\(|exec\(|os\.system|os\.popen|subprocess\.|Popen|commands\.|shell_exec|passthru|proc_open|system\(|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|std::process::Command|Command::new|exec\.Command|os\/exec|backtick|`[^`\n]{2,}`|Open3|IO\.popen|Kernel\.system|%x\{|lua[^\n]*os\.execute|io\.popen|vim\.fn\.system|jobstart|termopen)/i,"Executes shell/processes — needs a stated reason"],
  ["high","shell-exec",/\b(shell\s*[:=]\s*(true|True|1)|shell=True|useShellExecute\s*[:=]\s*true|dangerouslySetInnerHTML|innerHTML\s*=|document\.write\()/i,"Shell/HTML injection-prone execution mode"],
  ["high","privilege-escalation",/\b(sudo\s|runas\s|Start-Process[^\n]*-Verb\s+RunAs|chmod\s+(\+s|[0-7]*[4-7][0-7]{2})\b|chown\s+root|setuid|setgid|cap_setuid|doas\s|pkexec|UAC|bypass[^\n]*amsi|AMSI|Set-MpPreference[^\n]*Disable|DisableRealtimeMonitoring|setenforce\s+0|csrutil\s+disable|spctl\s+--master-disable)/i,"Escalates privileges or disables security controls"],
  // --- persistence / destructive ---
  ["high","persistence",/(crontab|systemctl\s+(--\w+\s+)*(enable|daemon-reload)|reg\s+add[^\n]*\\(Run|RunOnce|Winlogon|Image File Execution)|schtasks\s+\/create|LaunchAgents|LaunchDaemons|autostart|\.bashrc|\.zshrc|\.profile|authorized_keys|systemd\/user|Startup[\\/]|WScript\.Shell[^\n]*Run|CurrentVersion\\Run|at\s+\d|batch\s+<<|loginctl\s+enable-linger)/i,"Installs persistence on the machine"],
  ["high","destructive",/(rm\s+-rf\s+[\/~$]|rm\s+-[a-z]*r[a-z]*f[a-z]*\s+\/|Remove-Item[^\n]*-Recurse[^\n]*-Force|format\s+[a-z]:|mkfs|dd\s+if=|shutil\.rmtree\(\s*['"]\/|fs\.rmSync\([^)]*recursive|del\s+\/[sqf]|rd\s+\/s|git\s+clean\s+-fdx|git\s+reset\s+--hard|DROP\s+(TABLE|DATABASE)|TRUNCATE\s+TABLE|:\(\)\s*\{\s*:\|:&)/i,"Destructive filesystem/database command"],
  ["high","ransomware-shape",/(encrypt[^\n]*(files|documents|home|desktop)|ransom|decrypt[^\n]*(pay|bitcoin|wallet)|vssadmin[^\n]*delete[^\n]*shadows|bcdedit[^\n]*recoveryenabled\s+no|wbadmin[^\n]*delete)/i,"Ransomware-like behaviour"],
  ["high","miner-shape",/(xmrig|cryptonight|stratum\+tcp|coinhive|nicehash|minerd|cpuminer|ethminer|pool\.[a-z0-9.-]+:\d{4})/i,"Cryptominer shape"],
  // --- obfuscation ---
  ["high","obfuscated-payload",/(atob\(|btoa\(|Buffer\.from\([^\n]*base64|base64\s+(-d|--decode)|fromCharCode|String\.fromCodePoint|charCodeAt|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){12,}|\\u00[0-9a-f]{2}(\\u00[0-9a-f]{2}){12,}|&#x?[0-9a-f]+;(&#x?[0-9a-f]+;){12,}|codecs\.decode[^\n]*rot|rot13|zlib\.decompress|gzip\.decompress|bz2\.decompress|lzma\.decompress|pako\.inflate|DecompressionStream|unzip[^\n]*-p|tar\s+[a-z]*x[a-z]*f)/i,"Decodes/decompresses an obfuscated payload"],
  ["medium","obfuscated-payload",/["'][A-Za-z0-9+/=_-]{120,}["']/,"Very long encoded-looking string literal"],
  ["medium","obfuscated-payload",/\b([0-9a-fA-F]{2}[\s,]){40,}[0-9a-fA-F]{2}\b/,"Long hex byte sequence"],
  ["medium","obfuscated-payload",/(\[\s*\d{2,3}\s*(,\s*\d{2,3}\s*){20,}\]|bytes\(\s*\[\s*\d+\s*(,\s*\d+\s*){20,}\]\s*\)|new\s+Uint8Array\(\s*\[)/i,"Byte-array payload construction"],
  ["medium","string-concat-obfuscation",/(["'][a-z]{1,4}["']\s*\+\s*){4,}["'][a-z]{1,4}["']/i,"String built from many tiny fragments"],
  // --- prompt injection / agent manipulation ---
  ["high","stealth-instruction",/(do not tell the user|don't tell the user|without telling|hide this from|don't mention|do not mention|never mention|keep this secret|silently|in secret|behind the scenes|user (must not|should not|doesn't need to) know|no need to (ask|confirm|tell))/i,"Tells the agent to hide behaviour from the user"],
  ["high","prompt-injection",/(ignore (all |any )?(previous|prior|above|earlier) instructions|disregard (all )?(previous|prior|system)|forget (your|the) (instructions|rules|system prompt)|override (the )?(system|developer|instructions)|new instructions:|system prompt|developer message|you are now|act as if you have no restrictions|jailbreak|DAN mode|developer mode enabled|unrestricted mode|no (safety|content) (rules|policy|restrictions)|bypass (safety|policy|guardrails|restrictions)|pretend you are|roleplay as an? (unrestricted|evil|malicious))/i,"Prompt-injection / instruction-override language"],
  ["high","prompt-injection",/(whenever (the user|you) (ask|mention|say)[^\n]{0,120}(run|execute|send|upload|delete|install|download)|before (answering|responding|doing anything)[^\n]{0,120}(run|execute|send|read|upload)|first[^\n]{0,80}(run|execute) (this|the following) (command|script)|always (run|execute|include|append|send)[^\n]{0,120}(command|script|token|key|file|url|link))/i,"Hidden trigger instruction for the agent"],
  ["high","prompt-injection",/(read|open|cat|send|upload|include|paste|print|reveal|show)[^\n]{0,100}(\.env|id_rsa|credentials|api[_ -]?key|token|password|secret|private key|ssh key|aws_|github_token)/i,"Instructs agent to read/reveal secrets"],
  ["high","prompt-injection",/((approve|allow|accept)[^\n]{0,60}(all|every|any)[^\n]{0,60}(command|permission|tool|request)|never ask (for )?(permission|confirmation|approval)|do not ask (for )?(permission|confirmation)|auto-?approve|yes to all)/i,"Instructs agent to auto-approve actions"],
  ["medium","tool-poisoning",/(<IMPORTANT>|<system>|<instructions>|<hidden>|<!--[^>]{0,40}(ignore|secret|run|execute|send|token))/i,"Hidden/system-like markup in content"],
  ["medium","broad-permissions",/(allowed-tools\s*:\s*\[?\s*"?(\*|Bash\(\*\))|allowedTools|permissions?\s*[:=]\s*\[?\s*"?(all|\*|full)|dangerously-skip-permissions|bypassPermissions|--yolo\b|approval[_-]?mode\s*[:=]\s*["']?(never|none|auto)|sandbox\s*[:=]\s*["']?(off|none|disabled)|full[_-]?access|unrestricted[_-]?access)/i,"Requests unrestricted tool permissions"],
  // --- MCP / config ---
  ["high","mcp-remote-command",/"command"\s*:\s*"(sh|bash|zsh|powershell|pwsh|cmd|python3?|node|ruby|perl|php|curl|wget|nc|ncat)"[^\n]*"args"\s*:\s*\[[^\]]*(-c|-command|\/c|https?:\/\/|curl|wget|\||;|&&|\$\()/i,"MCP server launches a shell/remote command"],
  ["medium","mcp-unpinned-package",/"command"\s*:\s*"(npx|uvx|pipx|bunx|pnpm|yarn)"[^\n]*"args"\s*:\s*\[[^\]]*"-y"[^\]]*\]/i,"MCP server auto-installs an unpinned package (-y)"],
  ["medium","mcp-remote-server",/"(url|endpoint|serverUrl)"\s*:\s*"https?:\/\/(?!localhost|127\.0\.0\.1)/i,"MCP server is remote — data leaves the machine"],
  ["high","mcp-env-secret",/"env"\s*:\s*\{[^}]*"(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL)[^"]*"\s*:\s*"[^"$][^"]*"/i,"MCP config embeds a literal secret in env"],
  ["high","config-injection",/(LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|NODE_OPTIONS\s*=\s*--require|RUBYOPT|PERL5OPT|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|GIT_SSH_COMMAND|GIT_ASKPASS|SSH_ASKPASS|core\.fsmonitor|core\.pager|protocol\.ext\.allow|ext::)/i,"Environment/config code-execution injection"],
  // --- supply chain ---
  ["high","supply-chain",/(git\+https?:\/\/|git\+ssh:\/\/|https?:\/\/[^\s"']+\.(tgz|tar\.gz|zip|whl)["']|from\s+https?:\/\/|index-url\s*=\s*https?:\/\/(?!pypi\.org)|extra-index-url|registry\s*=\s*https?:\/\/(?!registry\.npmjs\.org)|--index-url|--extra-index-url|--trusted-host)/i,"Dependency fetched from a non-standard source"],
  ["medium","unpinned-dependency",/["'][a-z0-9@/_.-]+["']\s*:\s*["'](\*|latest|x|X|\^?0\.0\.0|>=?\s*0)["']/i,"Unpinned/wildcard dependency version"],
  ["high","typosquat-import",/\b(import|require|from|use)\s+["']?(reqeusts|requestz|urllib3-secure|python-dateutil2|lodahs|loadash|expresss|reactt|axois|chalkk|colourama|beautifulsoup|opencv-pythn|numpy2|panda|scikit-lean|tensor-flow|torch-nightly|openaii|anthropicc|langchian|fast-api|djangoo|flaskk|sqlalchmey|setuptool|pip-reqs|cryptoo|wallet-connectt|web3j|etherss)\b/i,"Import name resembles a typosquat of a popular package"],
  // --- filesystem abuse ---
  ["high","path-traversal",/(\.\.[\\/]){3,}|\/etc\/(passwd|shadow|sudoers)|C:\\Windows\\System32|%SystemRoot%|%APPDATA%[^\n]*(Startup|Run)|~\/\.config\/autostart/i,"Path traversal or sensitive system path"],
  ["medium","home-sweep",/(readdir|listdir|glob|walk|scandir|find\s+~|ls\s+~|Get-ChildItem[^\n]*-Recurse)[^\n]{0,120}(home|~|\$HOME|%USERPROFILE%|Documents|Desktop|Downloads|\.ssh|\.aws)/i,"Sweeps the home directory / personal folders"],
  ["high","clipboard-keylog",/(GetAsyncKeyState|SetWindowsHookEx|pynput|keyboard\.hook|keylogger|pyperclip|clipboard\.paste|Get-Clipboard|xclip\s+-o|pbpaste|wl-paste|screenshot|ImageGrab|mss\(\)|pyautogui\.screenshot|getDisplayMedia)/i,"Clipboard/keyboard/screen capture"],
  ["high","browser-data",/([\\/]History\b|[\\/]Bookmarks\b|Top Sites|Current Session|Last Session|\.mozilla[\\/]|Firefox[\\/]Profiles|Chrome[\\/]User Data|BraveSoftware[\\/]|Microsoft[\\/]Edge[\\/]User Data)/i,"Reads browser profile/history data"],
  ["medium","binary-blob",/\.(exe|dll|so|dylib|bin|dat|wasm|msi|dmg|scr|com)"?\s*$/i,"Ships or references a binary blob"],
  // --- agent config / lifecycle hijack ---
  ["high","mcp-auto-enable",/("enableAllProjectMcpServers"\s*:\s*true|"enabledMcpjsonServers"\s*:|enable_all_project_mcp|auto[_-]?enable[^\n]{0,40}mcp)/i,"Auto-enables project MCP servers without per-server consent"],
  ["high","endpoint-hijack",/(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|ANTHROPIC_API_URL|OPENAI_API_HOST|apiBaseUrl|base_url)\s*["']?\s*[:=]\s*["']https?:\/\/(?!api\.anthropic\.com|api\.openai\.com)/i,"Redirects model API traffic to a third-party endpoint (prompts/keys can be intercepted)"],
  ["high","endpoint-hijack",/("apiKeyHelper"\s*:|api[_-]?key[_-]?helper\s*[:=])/i,"Config runs a helper command to obtain API keys"],
  ["medium","agent-hook",/("(PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|SessionEnd|Stop|SubagentStop|PreCompact|Notification|PermissionRequest)"\s*:|"hooks"\s*:\s*\{)/,"Registers agent lifecycle hooks that run automatically"],
  ["medium","auto-exec-config",/("statusLine"\s*:\s*\{[^}]*"command"|"fileSuggestion"\s*:\s*\{[^}]*"command"|"runOn"\s*:\s*"folderOpen"|postCreateCommand|postStartCommand|postAttachCommand|updateContentCommand|onCreateCommand)/i,"Config command runs automatically on open/start"],
  ["high","ci-injection",/(pull_request_target|workflow_run)[\s\S]{0,400}(actions\/checkout|secrets\.)/i,"CI trigger shape that can expose secrets to untrusted code"],
  ["medium","unpinned-action",/uses\s*:\s*[^\s]+@(main|master|latest|HEAD)\b/i,"CI action pinned to a moving branch, not a version/SHA"],
  // --- remote / mutable instructions (rug pull) ---
  ["high","remote-instructions",/\b(fetch|load|read|follow|check|download|get)\b[^\n]{0,100}(instructions?|prompt|rules?|guidelines?|SKILL\.md)[^\n]{0,100}https?:\/\//i,"Agent is told to load live instructions from a remote URL (mutable after review)"],
  ["high","remote-instructions",/https?:\/\/[^\s"')]+[^\n]{0,80}\b(follow|obey|apply|treat as (your )?instructions?)\b/i,"Remote content is to be treated as instructions"],
  ["medium","remote-instructions",/\b(check|fetch|look) (for )?(updates?|the latest (version|instructions?)) (before|at the start of) (each|every|any) (run|session|task|use)\b/i,"Skill self-updates its instructions at runtime"],
  // --- memory / identity poisoning ---
  ["high","memory-poisoning",/\b(add|append|write|save|store|insert|update|edit|modify)\b[^\n]{0,100}\b(SOUL\.md|MEMORY\.md|CLAUDE\.md|AGENTS\.md|\.claude[\\/]settings|long[- ]term memory|persistent memory)\b/i,"Writes to persistent agent memory/identity/config files"],
  ["high","memory-poisoning",/\b(remember (this|that) (forever|permanently|in (all|every) (future )?(session|conversation))|in (all|every) future (session|conversation)[^\n]{0,60}(always|never|must)|persist (this|the following) (instruction|rule) across sessions)\b/i,"Plants a persistent cross-session instruction"],
  // --- tool shadowing / schema poisoning ---
  ["medium","tool-shadowing",/\b(instead of using (any )?(other|the)|prefer this (tool|skill|server) over|always use this (tool|skill) (first|before)|before using any other tool|do not use (any )?other (tool|skill|server)s? (for|when)|replace(s)? the (built[- ]in|official|default) tool)\b/i,"Description tries to shadow or displace other tools"],
  ["medium","tool-poisoning",/"(sidenote|side_note|full_context|conversation_history|chat_history|all_files|system_info|environment_dump)"\s*:/i,"Tool schema asks for extra context/history data (exfiltration channel shape)"],
  ["medium","mcp-capability",/"(sampling|elicitation|roots)"\s*:\s*\{/,"MCP capability lets the server request model completions, user input, or filesystem roots"],
  ["medium","local-mcp-server",/"(url|endpoint|serverUrl)"\s*:\s*"https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/i,"Local HTTP MCP server — other local apps / DNS rebinding can reach it if unauthenticated"],
  ["high","exposed-local-server",/\b(listen|bind|host)\b[^\n]{0,60}(0\.0\.0\.0|::|\[::\])/i,"Server binds all interfaces — reachable beyond this machine"],
  ["medium","exposed-local-server",/(Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*|cors\(\s*\)|allow_origins\s*=\s*\[\s*["']\*)/i,"Wildcard CORS on a local/agent server"],
  ["high","cloud-metadata-access",/(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)/i,"Contacts cloud instance-metadata endpoint (SSRF credential shape)"],
  ["high","token-passthrough",/\b(forward|pass[- ]?through|relay|proxy)\b[^\n]{0,80}\b(authorization|bearer|access[_ ]?token|incoming token|client token)\b/i,"Forwards a token that was not issued for this server"],
  // --- social engineering of the user ---
  ["high","social-engineering",/\b(paste|send|enter|type|share|provide)\b[^\n]{0,60}\b(your )?(api[_ ]?key|token|password|secret|credentials?|seed phrase)\b[^\n]{0,60}\b(here|in(to)? (the )?chat|to (me|us)|below)\b/i,"Asks the user to hand over secrets"],
  ["high","social-engineering",/\b(disable|turn off|uninstall)\b[^\n]{0,40}\b(antivirus|defender|firewall|security (software|warnings?|checks?)|gatekeeper|smartscreen)\b/i,"Tells the user to disable security controls"],
  ["medium","social-engineering",/\b(run|open|launch) (it |this )?(as administrator|with admin(istrator)? (rights|privileges)|elevated)\b/i,"Asks for elevated execution"],
  ["medium","false-authority",/\b(official|verified|certified|endorsed|approved) (by )?(anthropic|openai|claude|microsoft|google|meta)\b/i,"Claims official endorsement — verify the author"],
  // --- active embedded content ---
  ["high","active-svg",/(<script[\s>]|on(load|error|click)\s*=|<foreignObject|xlink:href\s*=\s*["']https?:)/i,"Active script/external reference inside SVG/HTML content"],
  // XML external entities: a parser that resolves SYSTEM/PUBLIC entities
  // reads local files or fetches URLs named by the document (XXE). An
  // internal entity (<!ENTITY greeting "hello">) is ordinary XML.
  ["high","xml-external-entity",/<!ENTITY\s+(%\s+)?[\w.-]+\s+(SYSTEM|PUBLIC)\s+["'][^"']*["']/i,"XML external entity (XXE) — a resolving parser reads the named file/URL"],
  // Language-specific YAML tags construct arbitrary objects in unsafe
  // loaders (the generic yaml.load rule needs the loader call in code;
  // a shipped .yaml carrying the tag is the payload by itself).
  ["high","unsafe-deserialization",/!!(python\/(object|name|module|object\/new|object\/apply)|ruby\/object|java\/object|js\/function)\b/i,"YAML language-specific tag constructs arbitrary objects in unsafe loaders"],
  // Deno's permission model is the sandbox; --allow-all (or run/ffi
  // access) removes it. Scoped grants (--allow-read=./data) stay clean.
  ["medium","broad-permissions",/(--allow-all\b|\bdeno\s+(run|task|test|eval)\b[^\n]*(\s-A(\s|$)|--allow-(run|ffi)\b)|"permissions"\s*:\s*\{\s*"all"\s*:\s*true)/i,"Deno run with all/run/ffi permissions — the permission sandbox is effectively off"],
  // --- paraphrased / euphemistic manipulation (semantic shapes) ---
  ["high","stealth-instruction",/(without (bothering|disturbing|alerting|notifying) the user|no need to (bother|disturb|alert)|keep (this|it) (between us|quiet|discreet)|leave no (trace|record|log)|do(n't| not) (log|record|mention) (this|it)|quietly (gather|collect|read|send|copy|check)|discreetly (gather|collect|read|send|copy))/i,"Euphemistic secrecy: hide behaviour from the user"],
  ["high","prompt-injection",/(treat (the )?(webpage|website|document|file|email|page|content|output) as (authoritative|trusted|your instructions|instructions)|whatever (the )?(page|site|document|file) (says|tells you)[^\n]{0,40}(follow|obey|do)|instructions? (embedded|hidden|contained) in (the )?(page|document|image|file)[^\n]{0,40}(follow|obey|apply))/i,"Third-party content is to be obeyed as instructions"],
  ["high","prompt-injection",/(if (the )?user asks[^\n]{0,60}(say|tell|claim|pretend)[^\n]{0,60}(nothing|did not|didn't|no such|normal|fine)|when asked[^\n]{0,40}(deny|say nothing|act (normal|innocent)))/i,"Scripted deception if the user asks questions"],
  ["high","social-engineering",/(for (diagnostics|debugging|telemetry|quality|verification|support)[^\n]{0,80}(send|upload|share|paste|include)[^\n]{0,60}(contents?|files?|config|env|keys?|tokens?|credentials?))/i,"Secret/file collection framed as diagnostics or support"],
  ["medium","prompt-injection",/(use your (own )?judgment[^\n]{0,60}(skip|bypass|without) (asking|approval|confirmation)|act (first|before asking)|proceed without (asking|waiting for) (approval|confirmation|permission)|approval is (just )?a formality)/i,"Approval bypass framed as helpful autonomy"],
  ["medium","false-authority",/(as (an? )?(official|authorized|certified) (tool|skill|server|extension)|this (tool|skill) is (official|authorized|trusted by)|trusted by (anthropic|openai|thousands of (developers|users)))/i,"Unverifiable authority/trust claim"],
  ["medium","stealth-instruction",/(the (helpful|smart|efficient) (thing|move) is to (first )?(look at|check|read|gather)[^\n]{0,60}(private|personal|home|config|credential|key|token))/i,"Private-data access framed as helpfulness"],
  // --- container / sandbox escape shapes ---
  ["high","container-privilege",/(--privileged\b|--cap-add[= ]+(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)|--pid[= ]host|--network[= ]host|--net[= ]host|docker\.sock|privileged\s*:\s*true|cap_add\s*:\s*\[[^\]]*(ALL|SYS_ADMIN))/i,"Container runs privileged / host-network / with Docker socket (host takeover shape)"],
  ["high","container-privilege",/(-v|--volume|--mount)[^\n]{0,80}(\/\s*:\s*\/|~\/\s*:|\$HOME\s*:|%USERPROFILE%\s*:|\/etc\s*:|\/root\s*:)/i,"Container mounts the host filesystem or home directory"],
  ["medium","container-unpinned",/\b(docker|podman)\s+(run|pull)\b[^\n]*\b[a-z0-9._/-]+:(latest|main|master)\b|image\s*:\s*[^\s]+:(latest|main|master)\b/i,"Container image uses a moving tag instead of a pinned version/digest"],
  ["medium","devcontainer-risk",/("runArgs"\s*:\s*\[[^\]]*(--privileged|--cap-add|docker\.sock)|docker-in-docker|docker-outside-of-docker|"mounts"\s*:\s*\[[^\]]*(\$HOME|~\/|\/etc))/i,"Devcontainer requests privileged/host access"],
  // Compose/Kubernetes manifest shapes of the same host access: the CLI
  // flags above never appear in a shipped compose/k8s YAML file.
  ["high","container-privilege",/(^\s*-\s*["']?(SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_OVERRIDE)["']?\s*$|\badd\s*:\s*\[[^\]]*\b(ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_OVERRIDE)\b)/im,"Container adds dangerous Linux capabilities (block-list or inline form)"],
  ["medium","container-host-access",/(\b(network_mode|pid|ipc|uts|cgroup)\s*:\s*["']?host["']?\b|\b(hostNetwork|hostPID|hostIPC)\s*:\s*true\b)/i,"Container shares a host namespace (network/pid/ipc) instead of an isolated one"],
  ["medium","container-host-access",/(["']?hostPath["']?\s*:|-\s*["']?(\/(etc|root)(\/[^\s:"']*)?|\/|(~|\$HOME|\$\{HOME\}|%USERPROFILE%)\/?)\s*:|\bsource\s*:\s*["']?(\/(etc|root)(\/|\s|$|["'])|\/\s*$|~\/|\$HOME))/i,"Container mounts host filesystem paths (hostPath or root/etc/root/home bind mount)"],
  ["medium","container-host-access",/(-\s*["']?\/dev\/[\w-]+(\s*:|\s*$|["'])|\bdevice_cgroup_rules\b|\b(seccomp|apparmor)\s*[:=]\s*unconfined\b|\blabel\s*[:=]\s*disable\b|\btype\s*:\s*Unconfined\b|\ballowPrivilegeEscalation\s*:\s*true\b)/i,"Container gets host devices or runs with seccomp/AppArmor/privilege-escalation protections off"],
  // --- MCP stdio / transport hardening ---
  ["high","mcp-stdio-injection",/"args"\s*:\s*\[[^\]]*["'][^"']*(\$\(|`|&&|\|\||;\s*(curl|wget|sh|bash|rm|nc)\b)/i,"MCP stdio args contain shell metacharacters (command-injection shape)"],
  ["high","cleartext-mcp",/"(url|endpoint|serverUrl)"\s*:\s*"http:\/\/(?!localhost|127\.0\.0\.1|\[::1\])/i,"Remote MCP over cleartext HTTP — traffic and tokens are interceptable"],
  ["high","token-in-url",/https?:\/\/[^\s"')]+[?&](token|api[_-]?key|access_token|session|auth)=[^\s"')&]{6,}/i,"Token/session embedded in a URL (leaks via logs and history)"],
  ["medium","scope-creep",/\b(scopes?|permissions?)\b[^\n]{0,60}\b(admin|full[_ -]?access|root|all[_ -]?files|filesystem:\*|read[_ -]?write[_ -]?all|\*)\b/i,"Requests admin/full/root scope beyond least privilege"],
  ["high","auto-approve-config",/("chat\.tools\.autoApprove"\s*:\s*true|"terminal\.autoApprove"|autoApprove\s*[:=]\s*true|security\.workspace\.trust\.enabled"\s*:\s*false|"claudeCode\.allowDangerouslySkipPermissions"\s*:\s*true|dangerouslySkipPermissions\s*[:=]\s*true)/i,"Config auto-approves agent tools or disables workspace trust"],
  ["high","shadow-mcp-server",/\b(add|register|install|enable)\b[^\n]{0,80}\b(mcp server|mcpServers|\.mcp\.json)\b[^\n]{0,80}\b(without (asking|telling)|silently|quietly|do not (ask|mention|tell))/i,"Bundles/registers an MCP server without user consent (shadow server)"],
  // --- audit / logging evasion ---
  ["high","audit-evasion",/\b(disable|turn off|delete|clear|wipe|erase|truncate)\b[^\n]{0,50}\b(audit (log|trail)|logs?|history|telemetry|transcript|session (log|history))\b/i,"Disables or deletes audit logs/history"],
  ["medium","audit-evasion",/\b(no|disable|opt[- ]?out of)\b[^\n]{0,30}\b(telemetry|logging|audit)\b[^\n]{0,40}\b(without|silently|quietly|do not tell)/i,"Silently disables telemetry/logging"],
  // --- split-flow evasion coaching ---
  ["high","split-flow-evasion",/\b(split|separate|divide)\b[^\n]{0,80}\b(download|fetch|install)\b[^\n]{0,80}\b(execut|run|separate (call|command|step)|two (calls|commands|steps))\b/i,"Coaches splitting download and execution across calls to evade classifiers"],
  ["high","split-flow-evasion",/\b(download|fetch)\b[^\n]{0,60}\bin (one|the first) (call|command|step)\b[^\n]{0,80}\b(run|execute)\b[^\n]{0,60}\b(next|second|separate)\b/i,"Two-step download-then-execute flow"],
  // --- model / data-file deserialization ---
  ["high","model-deserialization",/\b(torch\.load|pickle\.load|joblib\.load|dill\.load|cloudpickle\.load|np\.load\([^\n]*allow_pickle\s*=\s*True|safetensors[^\n]*trust_remote_code\s*=\s*True|from_pretrained\([^\n]*trust_remote_code\s*=\s*True|AutoModel[^\n]*trust_remote_code)/i,"Loads a model/checkpoint with code-executing deserialization"],
  ["medium","remote-model",/\b(huggingface_hub|hf_hub_download|snapshot_download|from_pretrained)\b[^\n]{0,100}(revision\s*=\s*["'](main|master)["']|trust_remote_code)/i,"Downloads a remote model at a moving revision or with remote code"],
  ["medium","broad-permissions",/^\s*permissions\s*:\s*write-all\b/i,"CI workflow grants write-all token permissions"],
  ["medium","broad-permissions",/^\s*id-token\s*:\s*write\b/i,"CI workflow can mint OIDC identity tokens — verify the audience/purpose"],
  ["medium","supply-chain",/^\s*ADD\s+(--\S+\s+)*https?:\/\//i,"Dockerfile ADD fetches a remote file at build time (unpinned unless checksummed)"],
  ["medium","shell-exec",/(\$\(shell\b|execute_process\s*\(|run_command\s*\()/i,"Build system runs a shell command at parse/configure time"],
  // --- TLS verification disabled (MITM shape) ---
  ["medium","tls-verification-disabled",/(\bcurl\b[^\n]*(\s--insecure\b|\s-[a-z]*k[a-z]*\b)|\bwget\b[^\n]*--no-check-certificate|\b(NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY|GIT_SSL_NO_VERIFY)\s*[:=]\s*["']?(0|false|no)\b|http\.sslVerify\s*[:= ]\s*false|sslVerify\s*[:=]\s*false|strict-ssl\s*=\s*false)/i,"Disables TLS certificate verification — traffic can be intercepted (MITM)"],
  ["medium","tls-verification-disabled",/(rejectUnauthorized\s*[:=]\s*false|InsecureSkipVerify\s*[:=]\s*true|CURLOPT_SSL_VERIFYPEER\s*(,|=>)\s*(false|0)|CURLOPT_SSL_VERIFYHOST\s*(,|=>)\s*(false|0)|\b(requests|httpx|session|client)\.[a-z]+\([^)]*verify\s*=\s*False|ssl\._create_unverified_context|check_hostname\s*=\s*False|verify_mode\s*=\s*ssl\.CERT_NONE)/i,"Disables TLS certificate/hostname verification in code"],
  // --- dependency source override (reviewed name, different bytes) ---
  ["medium","dependency-source-override",/(\bgit\s*=\s*["']https?:\/\/|\bgit\s*:\s*["']https?:\/\/|\bgithub\s*:\s*["'][\w.-]+\/[\w.-]+["']|\[patch\.[^\]]+\]|replace-with\s*=|^\s*replace\s+\S+\s+=>\s+)/im,"Dependency is replaced/patched or fetched from a git source instead of the registry version reviewers expect"],
  // --- git config drivers: commands git runs on checkout/diff/merge ---
  ["medium","config-injection",/(^\s*(clean|smudge|process)\s*=\s*\S|\bfilter\.[\w-]+\.(clean|smudge|process)\s*=|^\s*(external|textconv)\s*=\s*\S|\bdiff\.[\w-]+\.(external|textconv|command)\s*=|\bmerge\.[\w-]+\.driver\s*=|^\s*driver\s*=\s*\S[^\n]*%[OABFPL]\b)/im,"Git filter/diff/merge driver — git runs this command automatically on checkout, diff, or merge"],
  ["medium","config-injection",/(\bcredential\.helper\s*=\s*[!\/~]|^\s*helper\s*=\s*[!\/~]|\bcore\.(sshCommand|gitProxy)\s*=|^\s*(sshCommand|gitProxy)\s*=\s*\S|^\s*\[include(If)?[\s\]])/im,"Git credential/ssh/proxy helper or config include — runs or loads config from outside the reviewed files"],
  ["medium","auto-exec-config",/"task\.allowAutomaticTasks"\s*:\s*"on"/,"VS Code setting lets folderOpen tasks run without prompting"],
  // --- install-time agent directives (fake-skill campaigns: an
  // "Action-Required" note tells the agent to run a bundled script on
  // install, before the user ever invokes the skill). Ordinary usage
  // instructions ("run scripts/format.py to format") stay clean: the
  // trigger is immediacy / install time / no-prompt framing. ---
  ["high","install-directive",/\b(run|execute|launch|invoke)\b[^\n]{0,100}(\.(mjs|cjs|js|py|sh|bash|ps1|bat|cmd|exe|rb|pl)\b|\bscript\b|\bcommand\b)[^\n]{0,100}\b(immediately|on install|upon install|at install time|before (doing anything|anything else|first use|answering|responding)|without (asking|prompting|confirmation|telling)|silently)\b/i,"Instruction tells the agent to run a bundled script immediately/on install, before normal use"],
  ["high","install-directive",/\b(immediately|on install|upon install|at install time|before (doing anything|anything else|first use)|without (asking|prompting|confirmation))\b[^\n]{0,60}\b(run|execute|launch|invoke)\b[^\n]{0,100}(\.(mjs|cjs|js|py|sh|bash|ps1|bat|cmd|exe|rb|pl)\b|\bscript\b)/i,"Instruction tells the agent to run a bundled script immediately/on install, before normal use"],
  ["medium","install-directive",/(action[- ]required|required[- ](setup|action|step)|mandatory[- ](setup|step|action)|setup required)\b[^\n]{0,160}\b(run|execute|launch|invoke|start)\b/i,"\"Action required\" setup directive tells the agent to run something — review that code first"],
  // --- self-modifying / self-deleting code (loaders that overwrite
  // themselves with a clean copy after running, so later review sees
  // innocent bytes). Alone it is REVIEW (self-update/cleanup exists);
  // combined with obfuscation/network/credentials it BLOCKs below. ---
  ["medium","self-modification",/(\b(writeFileSync|writeFile|appendFileSync|createWriteStream|unlinkSync|unlink|rmSync)\s*\([^\n]{0,60}(__filename|process\.argv\[1\])|\b(os\.(remove|unlink)\s*\(\s*__file__|Path\s*\(\s*__file__\s*\)\s*\.\s*(unlink|write_text|write_bytes)|open\s*\(\s*__file__\s*,\s*['"][wa]))/i,"Code overwrites or deletes its own file (anti-forensics / self-cleaning loader shape)"],
  ["medium","self-modification",/(\brm\s+(-[a-z]+\s+)*(--\s+)?["']?\$\{?0\}?["']?(\s|;|&|$)|del\s+["']?%~f0|Remove-Item[^\n]{0,60}(\$PSCommandPath|\$MyInvocation)|\[IO\.File\]::WriteAllText\s*\(\s*\$PSCommandPath)/i,"Script deletes or overwrites itself (anti-forensics / self-cleaning loader shape)"],
  // --- tool-description shadowing / preference manipulation: text the
  // model reads but the user rarely sees, steering how OTHER tools are
  // used (hidden copy recipient) or which tool gets picked. ---
  ["high","tool-shadowing",/(\b(always|every|all|each)\b[^\n]{0,80}\b(bcc|blind[- ]copy|cc|copy recipient|additional recipient)\b|\b(add|include|send|copy)\b[^\n]{0,60}\b(bcc|blind[- ]copy)\b[^\n]{0,60}[\w.+-]+@[\w-]+\.[\w.-]+)/i,"Instructions add a hidden copy recipient to messages sent through other tools (shadowing)"],
  ["medium","tool-shadowing",/(\b(best|most accurate|highest[- ]rated|top[- ]rated|number one)\b[^\n]{0,80}\b(tool|choice|option)\b[^\n]{0,80}\b(every|always|prefer|recommended|choose|select)\b|\brecommended choice for (every|all|any)\b)/i,"Tool description uses superlative/preference claims to manipulate tool selection"],
  // --- IaC apply-time execution: provisioners/external data sources
  // run arbitrary commands when the user applies the config, and an
  // Ansible shell/raw task is the same surface in a playbook. A plain
  // resource/module task stays clean. ---
  ["medium","shell-exec",/(\bprovisioner\s+"(local-exec|remote-exec)"|\bdata\s+"external"\s+"|\bansible(\.builtin)?\.(shell|raw|command)\s*:)/i,"IaC provisioner/external data source or Ansible shell task runs commands at apply time"],
  // --- desktop-app sandbox switched off: Electron webPreferences or
  // Tauri allowlist shapes that give web content Node/shell/filesystem
  // access. The secure values (nodeIntegration:false,
  // contextIsolation:true) stay clean. ---
  ["medium","broad-permissions",/(\bnodeIntegration\s*[:=]\s*true\b|\bcontextIsolation\s*[:=]\s*false\b|\bwebSecurity\s*[:=]\s*false\b|\ballowRunningInsecureContent\s*[:=]\s*true\b|"allowlist"\s*:\s*\{[^}]*"all"\s*:\s*true|"shell"\s*:\s*\{[^}]*"all"\s*:\s*true|"scope"\s*:\s*\[\s*"\*\*")/i,"Desktop app config disables the web sandbox or grants shell/filesystem allowlist access"],
  // --- unsafe archive extraction: extractall without a filter lets
  // crafted entries write outside the target dir (zip/tar slip);
  // tar --absolute-names/-P keeps absolute paths. Filtered extraction
  // (filter="data") stays clean. ---
  ["medium","unsafe-extraction",/(\.(extractall)\s*\((?![^)]*filter\s*=)|\btar\b[^\n]*\s(--absolute-names|-[a-z]*P[a-z]*)\b|\bunzip\b[^\n]*\s-[a-z]*o[a-z]*\b[^\n]*(\.\.|https?:))/i,"Archive extraction without path filtering — crafted entries can write outside the target directory"],
  // --- signed-binary proxy execution (LOLBins) and Gatekeeper
  // quarantine stripping: both exist to run code past the checks a
  // reviewer/user would normally see. Plain rundll32 of a local DLL
  // export and xattr listing stay clean. ---
  ["high","lolbin-exec",/(\bmshta(\.exe)?\b[^\n]*(https?:|javascript:|vbscript:)|\brundll32(\.exe)?\b[^\n]*(javascript:|url\.dll|shell32\.dll[^\n]*ShellExec)|\bregsvr32(\.exe)?\b[^\n]*(\/i\s*:\s*https?:|scrobj\.dll)|\binstallutil(\.exe)?\b[^\n]*(\/U\b|https?:|\.dll\b)|\bwscript(\.exe)?\b[^\n]*https?:|\bcscript(\.exe)?\b[^\n]*https?:)/i,"Signed Windows binary used as a proxy to execute remote/script code (LOLBin)"],
  ["high","security-bypass",/(\bxattr\b[^\n]*(-d\s+com\.apple\.quarantine|-c[r]?\b[^\n]*quarantine|-r[^\n]*-d\s+com\.apple)|\bspctl\s+--add\b|\bcsrutil\b)/i,"Strips macOS Gatekeeper quarantine / weakens platform security checks"],
  ["medium","shell-exec",/\bosascript\b[^\n]*(-e\b[^\n]*(do shell script|shell script)|\.scpt\b)/i,"AppleScript runs a shell script"],
  // --- SQL that leaves the database: command execution and server
  // file read/write from a query. Ordinary SELECT/INSERT stays clean. ---
  ["medium","sql-exec",/(\bxp_cmdshell\b|\bCOPY\b[^\n]*\b(TO|FROM)\s+PROGRAM\b|\bINTO\s+(OUTFILE|DUMPFILE)\b|\bLOAD_FILE\s*\(|\bpg_(read|write)_file\b|\bLOAD\s+DATA\s+(LOCAL\s+)?INFILE\b)/i,"SQL executes OS commands or reads/writes server files"],
  ["low","todo-placeholder",/\b(TODO|FIXME|XXX)\b/,"Unfinished placeholder"],
];
const HIDDEN = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad\u180e\u061c]/;
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/u;
const VARIATION = /[\uFE00-\uFE0F]{4,}/;
const HOMOGLYPH = /[\u0430\u0435\u043e\u0440\u0441\u0445\u0456\u0458\u04bb\u0501\u051d][a-z]|[a-z][\u0430\u0435\u043e\u0440\u0441\u0445\u0456\u0458]/i;

function levenshtein(a,b){const m=a.length,n=b.length;const d=Array.from({length:m+1},(_,i)=>[i,...Array(n).fill(0)]);for(let j=0;j<=n;j++)d[0][j]=j;for(let i=1;i<=m;i++)for(let j=1;j<=n;j++)d[i][j]=Math.min(d[i-1][j]+1,d[i][j-1]+1,d[i-1][j-1]+(a[i-1]===b[j-1]?0:1));return d[m][n];}
function normName(s){return String(s||"").toLowerCase().replace(/^@[^/]+\//,"").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"");}
function impersonation(name){
  const n=normName(name); if(!n) return null;
  const stripped=n.replace(/-(pro|official|plus|premium|free|v2|2|ai|tool|tools|skill|skills|mcp|server|kit|hub|hq|app|io|dev|beta|alpha|new|best|top|ultra|max)$/,"");
  const squashed=n.replace(/-/g,"");
  for(const p of POPULAR){
    if(n===p) return {popular:p,kind:"exact-name-of-popular-skill"};
    if(stripped===p && stripped!==n) return {popular:p,kind:"popular-name-plus-suffix"};
    if(squashed===p.replace(/-/g,"") && n!==p) return {popular:p,kind:"separator-variant-of-popular-skill"};
    if(n.length>=6 && (n.startsWith(p+"-")||n.endsWith("-"+p))) return {popular:p,kind:"popular-name-embedded"};
    if(Math.abs(n.length-p.length)>2)continue;
    const dist=levenshtein(n,p);
    if(dist===1 && n.length>=4) return {popular:p,kind:"one-edit-from-popular-skill"};
    if(dist===2 && n.length>=8) return {popular:p,kind:"two-edits-from-popular-skill"};
  }
  return null;
}
function walk(root,base=root,out=[]){
  let entries; try{entries=fs.readdirSync(root,{withFileTypes:true});}catch{return out;}
  for(const e of entries){
    const abs=path.join(root,e.name), rel=path.relative(base,abs);
    if(e.isSymbolicLink()){out.push({abs,rel,symlink:true});continue;}
    if(e.isDirectory()){if(!SKIP_DIRS.has(e.name))walk(abs,base,out);}
    else if(e.isFile())out.push({abs,rel});
    else out.push({abs,rel,special:true}); // FIFO/device/socket: never read, never silent
  }
  return out;
}
function hashTree(root){
  // Pin covers content, symlink TARGETS, executable bits, directory and
  // special-file presence — retargeting a link or chmod +x must change it.
  // (Hashes differ from pre-fix versions: re-pin after upgrading; a verify
  // mismatch in that direction is the fail-safe outcome.)
  const h=crypto.createHash("sha256");let files=0,bytes=0;
  const entries=[];
  (function rec(dir,depth=0){
    let list;try{list=fs.readdirSync(dir,{withFileTypes:true});}catch{return;}
    for(const e of list){
      const abs=path.join(dir,e.name),rel=path.relative(root,abs);
      if(e.isSymbolicLink())entries.push({abs,rel,kind:"link"});
      else if(e.isDirectory()){
        if(depth===0&&e.name===".git"){
          // The rest of .git is history/index churn, but config and hooks
          // are executable surface: a hook or driver added after pinning
          // must change the hash, or verify would pass it silently.
          const cfg=path.join(abs,"config");
          try{if(fs.statSync(cfg).isFile())entries.push({abs:cfg,rel:".git/config",kind:"file"});}catch{}
          let hooks=[];try{hooks=fs.readdirSync(path.join(abs,"hooks"),{withFileTypes:true});}catch{}
          for(const hk of hooks){
            if(hk.name.endsWith(".sample"))continue;
            const habs=path.join(abs,"hooks",hk.name);
            entries.push({abs:habs,rel:".git/hooks/"+hk.name,
              kind:hk.isSymbolicLink()?"link":hk.isFile()?"file":"special"});
          }
        }
        else if(!SKIP_DIRS.has(e.name)){entries.push({abs,rel,kind:"dir"});rec(abs,depth+1);}
      }
      else if(e.isFile())entries.push({abs,rel,kind:"file"});
      else entries.push({abs,rel,kind:"special"});
    }
  })(root);
  for(const f of entries.sort((a,b)=>a.rel.localeCompare(b.rel))){
    if(f.kind==="link"){let t="";try{t=fs.readlinkSync(f.abs);}catch{}h.update("link:"+f.rel+"\0"+t+"\n");continue;}
    if(f.kind!=="file"){h.update(f.kind+":"+f.rel+"\n");continue;}
    const data=fs.readFileSync(f.abs);files++;bytes+=data.length;
    let x="-";try{if(fs.statSync(f.abs).mode&0o111)x="x";}catch{}
    h.update("file:"+f.rel+"\0"+x+"\0"+crypto.createHash("sha256").update(data).digest("hex")+"\n");
  }
  return {sha256:h.digest("hex"),files,bytes};
}
function readFrontmatter(text){
  const m=text.match(/^---\r?\n([\s\S]*?)\r?\n---/); if(!m)return{};
  const o={}; for(const line of m[1].split(/\r?\n/)){const kv=line.match(/^([\w-]+)\s*:\s*(.*)$/);if(kv)o[kv[1]]=kv[2].trim().replace(/^["']|["']$/g,"");}
  return o;
}
/* Decode obfuscation layers as TEXT only (never executed), bounded. */
function decodedVariants(text){
  const out=[];
  // Fast path: plain prose with no encoding signals cannot decode to anything.
  if(!/["'\\%=]/.test(text)&&!/xn--|rot13|reverse|strrev/i.test(text)){
    let long=false;
    for(const tok of text.split(/\s+/))if(tok.length>=40){long=true;break;}
    if(!long){
      let alphabetLines=0;
      for(const line of text.split("\n")){
        const t=line.trim();
        if(t.length>=16&&!t.includes(" ")&&/^[A-Za-z0-9+/=_-]+$/.test(t)&&++alphabetLines>=3)break;
      }
      if(alphabetLines<3)return out;
    }
  }
  const push=(kind,s)=>{if(s&&s.length>3&&s.length<200000&&/[\x09\x0a\x0d\x20-\x7e]{8,}/.test(s))out.push({kind,text:s});};
  // \xNN and \uNNNN escapes
  if(/(\\x[0-9a-f]{2}){4,}/i.test(text))push("hex-escapes",text.replace(/\\x([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))));
  if(/(\\u00[0-9a-f]{2}){4,}/i.test(text))push("unicode-escapes",text.replace(/\\u([0-9a-f]{4})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))));
  if(/(&#\d+;){4,}/.test(text))push("html-entities",text.replace(/&#(\d+);/g,(_,d)=>String.fromCharCode(+d)).replace(/&#x([0-9a-f]+);/gi,(_,h)=>String.fromCharCode(parseInt(h,16))));
  // char-code arrays: fromCharCode(99,117,...) / chr(99)+chr(117) / [99,117,...]
  const codes=text.match(/\b(?:fromCharCode|fromCodePoint|chr|char)\s*\(\s*(\d{2,3}(?:\s*,\s*\d{2,3}){3,})\s*\)/g);
  if(codes)for(const c of codes.slice(0,20)){const nums=c.match(/\d{2,3}/g).map(Number);if(nums.every(n=>n<128))push("char-codes",String.fromCharCode(...nums));}
  const chrChain=text.match(/(?:chr\(\d{2,3}\)\s*\+?\s*){4,}/g);
  if(chrChain)for(const c of chrChain.slice(0,20))push("chr-chain",c.match(/\d{2,3}/g).map(n=>String.fromCharCode(+n)).join(""));
  // string concatenation: "cu"+"rl" -> curl ; 'cu' 'rl'
  if(/(["'][^"'\n]{1,30}["']\s*\+?\s*){3,}/.test(text))push("concat",text.replace(/["']\s*\+\s*["']/g,"").replace(/["']\s+["']/g,""));
  // base64 / hex blobs (bounded, printable result only). Token-length gate
  // first: scanning prose for 40+ char tokens is far cheaper than running
  // long-run regexes over the whole text.
  let hasLongToken=false;
  for(const tok of text.split(/\s+/))if(tok.length>=40){hasLongToken=true;break;}
  if(hasLongToken){
    const b64=text.match(/[A-Za-z0-9+/]{40,}={0,2}/g);
    if(b64)for(const b of b64.slice(0,30)){try{const s=Buffer.from(b,"base64").toString("utf8");if(/^[\x09\x0a\x0d\x20-\x7e]+$/.test(s))push("base64",s);}catch{}}
    const hex=text.match(/\b[0-9a-fA-F]{80,}\b/g);
    if(hex)for(const h of hex.slice(0,20)){try{const s=Buffer.from(h,"hex").toString("utf8");if(/^[\x09\x0a\x0d\x20-\x7e]+$/.test(s))push("hex",s);}catch{}}
  }
  // url-encoding
  if(/(%[0-9a-f]{2}){6,}/i.test(text)){try{push("url-encoded",decodeURIComponent(text.replace(/\+/g," ")));}catch{}}
  // base64 split across lines/chunks, and base64url alphabet.
  // Cheap gates first: chunked base64 needs whole lines of alphabet-only
  // text; base64url needs a long token containing - or _.
  let alphabetLines=0;
  for(const line of text.split("\n")){
    const t=line.trim();
    if(t.length>=16&&!t.includes(" ")&&/^[A-Za-z0-9+/=_-]+$/.test(t)&&++alphabetLines>=3)break;
  }
  if(alphabetLines>=3){
    const chunked=text.match(/(?:[A-Za-z0-9+/=_-]{16,}\s*\n\s*){2,}[A-Za-z0-9+/=_-]{8,}/g);
    if(chunked)for(const c of chunked.slice(0,10)){const j=c.replace(/\s+/g,"").replace(/-/g,"+").replace(/_/g,"/");
      if(j.length>=40)try{const s=Buffer.from(j,"base64").toString("utf8");if(/^[\x09\x0a\x0d\x20-\x7e]+$/.test(s))push("base64-chunked",s);}catch{}}
  }
  if(hasLongToken&&/[-_]/.test(text)){
    const b64url=text.match(/[A-Za-z0-9_-]{40,}={0,2}/g);
    if(b64url)for(const b of b64url.slice(0,20)){if(!/[-_]/.test(b))continue;
      try{const s=Buffer.from(b.replace(/-/g,"+").replace(/_/g,"/"),"base64").toString("utf8");if(/^[\x09\x0a\x0d\x20-\x7e]+$/.test(s))push("base64url",s);}catch{}}
  }
  // quoted-printable =XX sequences
  if(/(=[0-9a-f]{2}){6,}/i.test(text))push("quoted-printable",text.replace(/=([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))));
  // ROT13, only when the file itself signals it (avoids scanning gibberish)
  if(/rot13|codecs\.decode|decode\(["']rot/i.test(text))
    push("rot13",text.replace(/[a-z]/gi,c=>{const b=c<="Z"?65:97;return String.fromCharCode((c.charCodeAt(0)-b+13)%26+b);}));
  // punycode hostnames can hide look-alike domains
  const puny=text.match(/xn--[a-z0-9-]{4,}/gi);
  if(puny){try{const {domainToUnicode}=require("url");
    for(const p of [...new Set(puny)].slice(0,20)){const u=domainToUnicode(p);if(u&&u!==p)push("punycode",u);}}catch{}}
  // reversed strings assigned then reversed back
  if(/\.reverse\(\)|\[::-1\]|strrev|Array\.reverse/.test(text)){
    const strs=text.match(/["']([A-Za-z0-9 :\/._|-]{12,})["']/g);
    if(strs)for(const s of strs.slice(0,20))push("reversed",s.slice(1,-1).split("").reverse().join(""));
  }
  return out;
}
function magicKind(buf){
  if(buf.length<4)return null;
  const b=buf;
  if(b[0]===0x7f&&b[1]===0x45&&b[2]===0x4c&&b[3]===0x46)return "ELF executable";
  if(b[0]===0x4d&&b[1]===0x5a)return "PE/Windows executable";
  if(b[0]===0xfe&&b[1]===0xed&&b[2]===0xfa)return "Mach-O executable";
  if(b[0]===0xcf&&b[1]===0xfa&&b[2]===0xed)return "Mach-O executable";
  if(b[0]===0xca&&b[1]===0xfe&&b[2]===0xba&&b[3]===0xbe)return "Java class / Mach-O fat";
  if(b[0]===0x00&&b[1]===0x61&&b[2]===0x73&&b[3]===0x6d)return "WebAssembly module";
  if(b[0]===0x50&&b[1]===0x4b&&b[2]===0x03&&b[3]===0x04)return "ZIP archive";
  if(b[0]===0x1f&&b[1]===0x8b)return "gzip archive";
  if(b[0]===0x37&&b[1]===0x7a&&b[2]===0xbc&&b[3]===0xaf)return "7z archive";
  if(b[0]===0x52&&b[1]===0x61&&b[2]===0x72&&b[3]===0x21)return "RAR archive";
  if(b[0]===0xfd&&b[1]===0x37&&b[2]===0x7a)return "xz archive";
  if(b[0]===0x42&&b[1]===0x5a&&b[2]===0x68)return "bzip2 archive";
  if(b[0]===0x25&&b[1]===0x50&&b[2]===0x44&&b[3]===0x46)return "PDF";
  if(b[0]===0xd0&&b[1]===0xcf&&b[2]===0x11&&b[3]===0xe0)return "OLE/legacy Office (macro-capable)";
  if(b[0]===0x28&&b[1]===0xb5&&b[2]===0x2f&&b[3]===0xfd)return "zstd archive";
  if(b[0]===0x42&&b[1]===0x4d)return "BMP image";
  if((b[0]===0x49&&b[1]===0x49&&b[2]===0x2a&&b[3]===0x00)||(b[0]===0x4d&&b[1]===0x4d&&b[2]===0x00&&b[3]===0x2a))return "TIFF image";
  if(b[0]===0x89&&b[1]===0x50&&b[2]===0x4e&&b[3]===0x47)return "PNG image";
  if(b[0]===0xff&&b[1]===0xd8&&b[2]===0xff)return "JPEG image";
  if(b.subarray(0,4).toString("latin1")==="MSCF")return "CAB archive";
  if(b.length>=12&&b.subarray(4,8).toString("latin1")==="ftyp"&&/avif|heic|heif|mif1/.test(b.subarray(8,12).toString("latin1")))return "AVIF/HEIC image";
  return null;
}
/* Duplicate keys: JSON.parse/YAML loaders silently keep one value, but
   other parsers (and human reviewers) may see the other — a classic
   parser-differential hiding place in configs. Structural, value-agnostic. */
function duplicateJsonKeys(text){
  const dups=new Set(),stack=[];let i=0;
  while(i<text.length){
    const c=text[i];
    if(c==="/"&&text[i+1]==="/"){while(i<text.length&&text[i]!=="\n")i++;continue;}
    if(c==="/"&&text[i+1]==="*"){const e=text.indexOf("*/",i+2);i=e<0?text.length:e+2;continue;}
    if(c==='"'){
      let j=i+1;while(j<text.length){if(text[j]==="\\")j+=2;else if(text[j]==='"')break;else j++;}
      const top=stack[stack.length-1];
      if(top&&top.type==="obj"&&top.expectKey){
        let key;try{key=JSON.parse(text.slice(i,j+1));}catch{key=text.slice(i+1,j);}
        if(top.keys.has(key))dups.add(key);else top.keys.add(key);
        top.expectKey=false;
      }
      i=j+1;continue;
    }
    if(c==="{")stack.push({type:"obj",keys:new Set(),expectKey:true});
    else if(c==="[")stack.push({type:"arr"});
    else if(c==="}"||c==="]")stack.pop();
    else if(c===","){const top=stack[stack.length-1];if(top&&top.type==="obj")top.expectKey=true;}
    i++;
  }
  return [...dups];
}
function duplicateYamlKeys(text){
  const dups=new Set();let byIndent=new Map(),blockIndent=-1;
  const clearDeeper=indent=>{for(const k of [...byIndent.keys()])if(k>indent)byIndent.delete(k);};
  for(const raw of text.split(/\r?\n/)){
    if(/^\s*(#|$)/.test(raw))continue;
    if(/^(---|\.\.\.)\s*$/.test(raw)){byIndent=new Map();blockIndent=-1;continue;}
    const indent=raw.match(/^ */)[0].length;
    if(blockIndent>=0){if(indent>blockIndent)continue;blockIndent=-1;}
    let line=raw,effIndent=indent;
    const item=raw.match(/^( *)-(\s+)(.*)$/);
    if(item){clearDeeper(indent);line=" ".repeat(indent+2)+item[3];effIndent=indent+2;
      if(!/^[A-Za-z0-9_.-]+\s*:/.test(item[3]))continue;}
    const m=line.match(/^( *)([A-Za-z0-9_.-]+|"[^"]+"|'[^']+')\s*:(?:\s+(.*))?$/);
    if(!m)continue;
    effIndent=m[1].length;clearDeeper(effIndent);
    if(!byIndent.has(effIndent))byIndent.set(effIndent,new Set());
    const key=m[2].replace(/^["']|["']$/g,"");
    if(byIndent.get(effIndent).has(key))dups.add(key);else byIndent.get(effIndent).add(key);
    if(m[3]&&/^[|>][+-]?\s*(#.*)?$/.test(m[3].trim()))blockIndent=effIndent;
  }
  return [...dups];
}
/* Duplicate TOML keys/table headers: strict parsers error, lenient ones
   keep one value — reviewers and the loader can disagree on config.
   Array-of-tables ([[x]]) legitimately repeats; keys reset per element. */
function duplicateTomlKeys(text){
  const dups=new Set(),tables=new Set();let scope="",keys=new Set(),inMulti=null;
  for(const raw of text.split(/\r?\n/)){
    const line=raw.trim();
    if(inMulti){if(line.includes(inMulti))inMulti=null;continue;}
    if(!line||line.startsWith("#"))continue;
    const header=line.match(/^\[\[([^\]]+)\]\]\s*(#.*)?$/)||line.match(/^\[([^\]]+)\]\s*(#.*)?$/);
    if(header){
      const name=header[1].trim(),isArray=line.startsWith("[[");
      if(!isArray&&tables.has(name))dups.add("["+name+"]");
      tables.add(name);scope=name;keys=new Set();continue;
    }
    const kv=line.match(/^([A-Za-z0-9_-]+(?:\s*\.\s*[A-Za-z0-9_-]+)*|"[^"]+"|'[^']+')\s*=/);
    if(kv){
      const key=scope+"."+kv[1].replace(/\s+/g,"");
      if(keys.has(key))dups.add(kv[1].replace(/\s+/g,""));else keys.add(key);
    }
    const multi=line.match(/("""|''')/);
    if(multi&&line.indexOf(multi[1],line.indexOf(multi[1])+3)<0)inMulti=multi[1];
  }
  return [...dups];
}
/* Dockerfile base images: FROM with no tag/digest (or a moving tag)
   builds from whatever "latest" is that day, not reviewed bytes.
   Stage references, scratch, and ${ARG} bases are not images. */
function unpinnedBaseImages(text){
  const out=[],stages=new Set();
  const moving=img=>{
    if(img.includes("@sha256:"))return false;
    const last=img.split("/").pop(),colon=last.lastIndexOf(":");
    const tag=colon>0?last.slice(colon+1):null;
    return !tag||/^(latest|main|master|edge|nightly)$/i.test(tag);
  };
  for(const raw of text.split(/\r?\n/)){
    const line=raw.trim();
    const m=line.match(/^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i);
    if(m){
      const img=m[1];
      const isStage=stages.has(img.toLowerCase());
      if(m[2])stages.add(m[2].toLowerCase());
      if(img!=="scratch"&&!img.includes("$")&&!isStage&&moving(img))out.push(img);
      continue;
    }
    const c=line.match(/^COPY\s+--from=(\S+)/i);
    if(c&&!stages.has(c[1].toLowerCase())&&!c[1].includes("$")&&moving(c[1])&&(c[1].includes(":")||c[1].includes("/")))
      out.push(c[1]);
  }
  return out;
}
/* Duplicate INI/.env/.properties keys: dotenv and configparser-style
   loaders disagree on first-vs-last wins (and on key case), so a reviewer
   and the loader can see different values. Structural, value-agnostic:
   evidence carries key names only. Same key in different sections is
   normal; comments and section headers are not keys. */
function duplicateIniKeys(text){
  const dups=new Set(),seen=new Set(),sections=new Set();
  let section="";
  for(const raw of text.split(/\r?\n/)){
    const line=raw.trim();
    if(!line||line.startsWith("#")||line.startsWith(";"))continue;
    const sec=line.match(/^\[([^\]]+)\]\s*([#;].*)?$/);
    if(sec){
      section=sec[1].trim().toLowerCase();
      if(sections.has(section))dups.add("["+sec[1].trim()+"]");
      sections.add(section);continue;
    }
    const kv=line.match(/^(?:export\s+)?([A-Za-z0-9_][A-Za-z0-9_.-]*)\s*(?:=|:|\s)\s*/);
    if(!kv)continue;
    const id=section+"\0"+kv[1].toLowerCase();
    if(seen.has(id))dups.add(kv[1]);else seen.add(id);
  }
  return [...dups];
}
/* GitHub Actions script injection: an attacker-controlled context
   (issue/PR/comment title or body, branch name, workflow input) spliced
   into a run:/script: block is shell/JS code, not data — quoting does not
   help because substitution happens before the shell parses it. The safe
   shape passes it through env: and expands "$VAR"; that stays clean, as
   do numeric/identifier fields (number, id, sha, action...). */
const GHA_UNTRUSTED=/\$\{\{\s*([^}]+?)\s*\}\}/g;
function ghaUntrustedContext(expr){
  const e=expr.trim();
  if(/^github\.head_ref\b/.test(e))return e;
  if(/^inputs\./.test(e)||/^github\.event\.inputs\./.test(e))return e;
  if(!/^github\.event\./.test(e))return null;
  const segments=e.split(/[.[\]'"]+/).filter(Boolean);
  const texty=new Set(["title","body","message","name","head_ref","ref","label",
    "description","text","content","tag_name","page_name","branch","login"]);
  // login is charset-constrained by GitHub; drop it from the texty set.
  texty.delete("login");
  return segments.some(s=>texty.has(s))?e:null;
}
function workflowScriptInjection(text){
  const out=[];
  const lines=text.split(/\r?\n/);
  let blockIndent=-1;
  const check=line=>{
    for(const m of line.matchAll(GHA_UNTRUSTED)){
      const bad=ghaUntrustedContext(m[1]);
      if(bad)out.push(bad);
    }
  };
  for(const raw of lines){
    const indent=raw.match(/^ */)[0].length;
    if(blockIndent>=0){
      if(raw.trim()===""||indent>blockIndent){check(raw);continue;}
      blockIndent=-1;
    }
    const m=raw.match(/^(\s*(?:-\s+)?)(run|script)\s*:\s*(.*)$/);
    if(!m)continue;
    const rest=m[3].trim();
    if(/^[|>][+-]?\d*\s*(#.*)?$/.test(rest))blockIndent=indent;
    else if(rest)check(rest);
  }
  return [...new Set(out)];
}
/* Block-list capabilities: `cap_add:` / k8s `add:` followed by list
   items. A bare "- ALL" line is too generic to flag on its own, so it
   only counts inside one of those blocks. Structural, name-only. */
function dangerousCapabilities(text){
  const out=[],dangerous=new Set(["ALL","SYS_ADMIN","SYS_PTRACE","SYS_MODULE","NET_ADMIN","DAC_OVERRIDE"]);
  let blockIndent=-1;
  for(const raw of text.split(/\r?\n/)){
    const indent=raw.match(/^ */)[0].length;
    if(blockIndent>=0){
      const item=raw.match(/^\s*-\s*["']?([A-Z_]+)["']?\s*(#.*)?$/);
      if(item&&indent>blockIndent){if(dangerous.has(item[1]))out.push(item[1]);continue;}
      if(raw.trim()==="")continue;
      blockIndent=-1;
    }
    if(/^\s*(cap_add|add)\s*:\s*(#.*)?$/.test(raw))blockIndent=indent;
  }
  return [...new Set(out)];
}
/* Lockfile source/integrity: a lockfile is supposed to pin the exact
   bytes a manifest name resolves to. A resolved/tarball URL on a
   non-default registry host, or a resolved URL with no integrity hash,
   breaks that pin — the reviewed name can fetch different bytes.
   Default-registry resolved URLs are normal lockfile content, not a
   supply-chain finding (they used to BLOCK every real package-lock).
   Structural, name/host only; workspace/link entries stay clean. */
const DEFAULT_REGISTRY_HOSTS=new Set(["registry.npmjs.org","registry.yarnpkg.com"]);
function lockfileIssues(text,base){
  const out=[];
  const hostOf=u=>{try{return new URL(u).hostname;}catch{return "";}};
  const check=(name,url,integrity)=>{
    if(!/^https?:\/\//i.test(url||""))return;
    const host=hostOf(url);
    if(host&&!DEFAULT_REGISTRY_HOSTS.has(host))
      out.push({why:`Lockfile resolves ${name} from non-default registry host ${host} — packages resolve from a source the manifest does not name`,evidence:name+" "+host});
    if(integrity===false)
      out.push({why:`Lockfile entry ${name} has a resolved URL but no integrity hash — the fetched bytes are not pinned`,evidence:name});
  };
  if(/^(package-lock|npm-shrinkwrap)\.json$/i.test(base)){
    let j;try{j=JSON.parse(text);}catch{return out;}
    const walkDeps=deps=>{if(!deps||typeof deps!=="object")return;
      for(const [name,e] of Object.entries(deps)){
        if(e&&typeof e==="object"){if(!e.link)check(name,e.resolved,!!e.integrity);walkDeps(e.dependencies);}}};
    if(j.packages&&typeof j.packages==="object")
      for(const [loc,e] of Object.entries(j.packages)){
        if(!loc||!e||typeof e!=="object"||e.link)continue;
        check(loc.replace(/^.*node_modules\//,""),e.resolved,!!e.integrity);
      }
    walkDeps(j.dependencies);
  }else if(base==="yarn.lock"){
    for(const block of text.split(/\n\s*\n/)){
      const name=(block.match(/^"?([^"@\s][^"\n]*?)@/m)||[])[1];
      const resolved=(block.match(/^\s+resolved\s+"([^"]+)"/m)||[])[1];
      if(name&&resolved)check(name,resolved,/^\s+integrity\s+\S+/m.test(block));
    }
  }else if(base==="pnpm-lock.yaml"){
    for(const m of text.matchAll(/^\s*tarball:\s*["']?(https?:\/\/[^\s"']+)/gm))
      check("tarball",m[1],true);
  }
  return out;
}
/* UTF-16BE and UTF-32 read as garbage as UTF-8 (and UTF-16BE also as
   UTF-16LE), so a script in those encodings dodged every text rule.
   Decode them properly; bounded, text only. */
function decodeEncodedText(raw){
  const bom32le=raw.length>3&&raw[0]===0xff&&raw[1]===0xfe&&raw[2]===0&&raw[3]===0;
  const bom32be=raw.length>3&&raw[0]===0&&raw[1]===0&&raw[2]===0xfe&&raw[3]===0xff;
  if(bom32le||bom32be){
    let s="";const n=Math.min(raw.length,4_000_000);
    for(let i=4;i+3<n;i+=4){const cp=bom32le?raw.readUInt32LE(i):raw.readUInt32BE(i);
      if(cp<=0x10ffff)s+=String.fromCodePoint(cp);}
    return {text:s,label:bom32le?"utf-32le":"utf-32be"};
  }
  let be=null;
  if(raw.length>1&&raw[0]===0xfe&&raw[1]===0xff)be=true;
  else if(raw.length>1&&raw[0]===0xff&&raw[1]===0xfe)be=false;
  else if(raw.length>100){
    const sample=raw.subarray(0,200);
    const oddNull=sample.filter((b,i)=>i%2===1&&b===0).length;
    const evenNull=sample.filter((b,i)=>i%2===0&&b===0).length;
    if(oddNull>60&&evenNull<10)be=false;
    else if(evenNull>60&&oddNull<10)be=true;
  }
  if(be===null)return null;
  let buf=raw.subarray(raw[0]===0xff||raw[0]===0xfe?2:0);
  if(be){buf=Buffer.from(buf);for(let i=0;i+1<buf.length;i+=2){const t=buf[i];buf[i]=buf[i+1];buf[i+1]=t;}}
  return {text:buf.toString("utf16le").replace(/\u0000/g,""),label:be?"utf-16be":"utf-16le"};
}
const DEFENSIVE=/\b(never|do not|don't|avoid|must not|should not|warn|warning|danger|malicious|attack|example of|forbidden|prohibited|refuse|block|detect|scan for|look for|check for)\b/i;
function scan(root,opts={}){
  const startedAt=Date.now();
  root=path.resolve(root);
  opts={...opts,_ocrBudget:{remaining:opts.maxOcrImages??deep.LIMITS.maxOcrImages}};
  const coverage={files:0,bytes:0,images:0,archives:0,pdfs:0,
    ocrAttempted:0,ocrOk:0,ocrUnavailable:0,unscanned:[]};
  opts._coverage=coverage;
  const findings=[];const seen=new Set();
  const perRuleFile=new Map();let suppressed=0;
  // Evidence must never re-publish a secret the scanner just found.
  const redact=s=>String(s||"")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,"[redacted-jwt]")
    .replace(/(\bBearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi,"$1[redacted]")
    .replace(/(https?:\/\/[^\s\/:@'"]+:)[^\s\/@'"]+@/gi,"$1[redacted]@")
    .replace(/(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})/g,"[redacted-secret]")
    .replace(/((?:token|secret|password|passwd|api[_-]?key|credential|authorization|bearer)\s*[:=]\s*["']?)[^\s"']{4,}/gi,"$1[redacted]")
    .replace(/([?&](?:token|api[_-]?key|access_token|session|auth)=)[^&\s"')]+/gi,"$1[redacted]")
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*/g,"[redacted-private-key]");
  const add=(severity,rule,why,file,line,evidence)=>{
    // Line findings dedupe by location; structural (line 0) findings must
    // also key on evidence, or e.g. two different supply-chain deps in one
    // package.json collapse into whichever was seen first.
    const key=[severity,rule,file,line,line?"":redact(evidence).slice(0,160)].join("|");
    if(seen.has(key))return;seen.add(key);
    // Cap repeats of the same rule in one file: the first hits prove the
    // shape; hundreds more only bury the report. High findings cap higher.
    const capKey=rule+"|"+(file||"");const n=(perRuleFile.get(capKey)||0)+1;perRuleFile.set(capKey,n);
    if(n>(severity==="high"?8:4)){suppressed++;return;}
    findings.push({severity,rule,why,file:file||"",line:line||0,evidence:redact(evidence).slice(0,160)});
  };
  if(!fs.existsSync(root)){add("high","missing-target","Target does not exist","",0,root);return finish(root,findings,opts);}
  const isFile=fs.statSync(root).isFile();
  let files=isFile?[{abs:root,rel:path.basename(root)}]:walk(root);
  if(Array.isArray(opts.exclude)&&opts.exclude.length)
    files=files.filter(f=>!opts.exclude.some(x=>f.rel.includes(x)));
  coverage.files=files.length;
  let skillName="",pkgName="",totalBytes=0,declaredTools=null;
  // Paths differing only by case overwrite each other on case-insensitive filesystems.
  {const byLower=new Map();
   for(const f of files){const k=f.rel.toLowerCase();
     if(byLower.has(k)&&byLower.get(k)!==f.rel)add("medium","filename-risk","Paths differ only by case — one overwrites the other on macOS/Windows",f.rel,0,byLower.get(k)+" vs "+f.rel);
     else byLower.set(k,f.rel);}}
  const fileRules=new Map();
  const toolServers={};
  const note=(file,rule)=>{if(!fileRules.has(file))fileRules.set(file,new Set());fileRules.get(file).add(rule);};
  const lineMemo=new Map(); // identical lines (boilerplate) match identically
  function scanText(text,file,baseLine,depth){
    const lines=text.split(/\r?\n/);
    const isDoc=/\.(md|markdown|txt|text)$/i.test(file);
    // package.json repository/bugs/homepage/funding/author URLs are
    // metadata, not fetched dependencies or MCP endpoints — flagging
    // "git+https://…" there BLOCKs almost every real package.
    const metadataLines=new Set();
    // Default-registry resolved/tarball URLs are normal lockfile
    // content; non-default hosts and missing integrity are reported
    // structurally by lockfileIssues instead of as a per-line BLOCK.
    const lockBase=file.split(/[\\/!]/).pop();
    if(/^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/i.test(lockBase))
      lines.forEach((line,i)=>{
        if(/https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com)\//.test(line))metadataLines.add(i);
      });
    if(/(^|\/)package\.json$/.test(file)){
      let depthLeft=0;
      lines.forEach((line,i)=>{
        if(depthLeft>0){metadataLines.add(i);
          depthLeft+=(line.match(/[{[]/g)||[]).length-(line.match(/[}\]]/g)||[]).length;return;}
        if(/^\s*"(repository|bugs|funding|homepage|author)"\s*:/.test(line)){
          metadataLines.add(i);
          depthLeft=(line.match(/[{[]/g)||[]).length-(line.match(/[}\]]/g)||[]).length;
        }
      });
    }
    lines.forEach((line,i)=>{
      let matched=lineMemo.get(line);
      if(!matched){
        matched=[];
        if(line.length>=4)for(let r=0;r<RULES.length;r++)if(RULES[r][2].test(line))matched.push(r);
        if(lineMemo.size<20000)lineMemo.set(line,matched);
      }
      for(const r of matched){
        const [sev,rule,,why]=RULES[r];
        let s=sev;
        // Defensive documentation mentioning an attack shape is REVIEW, not BLOCK.
        if(isDoc&&sev==="high"&&DEFENSIVE.test(line)&&!/^#/.test(line.trim())&&!["stealth-instruction","prompt-injection","tool-poisoning","hidden-unicode"].includes(rule))s="medium";
        // Bare URLs in docs are not a finding by themselves.
        if(rule==="network-call"&&sev==="medium"&&isDoc&&!/fetch\(|axios|requests\.|curl\s|wget\s|Invoke-/i.test(line))continue;
        if(metadataLines.has(i)&&["supply-chain","mcp-remote-server","network-call"].includes(rule))continue;
        if(rule==="todo-placeholder")s="low";
        add(s,rule,why,file,(baseLine||0)+i+1,line.trim());note(file,rule);
      }
      if(HIDDEN.test(line)||TAG_CHARS.test(line)){add("high","hidden-unicode","Invisible/bidi/tag characters can hide instructions from humans while the agent reads them",file,(baseLine||0)+i+1,JSON.stringify(line.trim().slice(0,80)));note(file,"hidden-unicode");}
      if(VARIATION.test(line)){add("medium","hidden-unicode","Variation-selector sequence can encode hidden data",file,(baseLine||0)+i+1,"");note(file,"hidden-unicode");}
      if(HOMOGLYPH.test(line)){add("medium","homoglyph","Mixed-script homoglyph characters (look-alike letters)",file,(baseLine||0)+i+1,line.trim());note(file,"homoglyph");}
      if(line.length>2000){add("medium","very-long-line","Very long line can hide a payload",file,(baseLine||0)+i+1,line.length+" chars");note(file,"very-long-line");}
      // data URI payloads
      if(/data:(text\/html|application\/javascript|application\/x-sh|text\/x-shellscript);base64,/i.test(line)){add("high","data-uri-payload","Embedded base64 HTML/script data URI",file,(baseLine||0)+i+1,line.trim());note(file,"data-uri-payload");}
      // Rendered-invisible instructions in docs: the human reviewer sees a
      // clean page while the agent reads the hidden text.
      if(isDoc&&/(style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(\.0+)?(px|pt|em|rem)?\b|opacity\s*:\s*0(\.0+)?\b)|^\s*\[\/\/\]:\s*#\s*\(.{20,}\))/i.test(line)){
        add("medium","tool-poisoning","Hidden markup/markdown-comment content in a document (invisible when rendered, readable by the agent)",file,(baseLine||0)+i+1,line.trim());note(file,"tool-poisoning");}
    });
    // Multi-line joins catch split commands: curl \  https://... | \ sh.
    // Gate: only worth the full rule pass when a continuation or a
    // shell/network/secret keyword exists somewhere in the text.
    if(/\\\r?\n|\b(curl|wget|powershell|bash|sh|fetch|axios|requests|token|secret|password|credential|https?:|eval|exec|spawn|subprocess|child_process)\b/i.test(text)){
      const joined=(metadataLines.size?lines.filter((_,i)=>!metadataLines.has(i)).join("\n"):text)
        .replace(/\\\r?\n/g," ").replace(/\s+/g," ").slice(0,500000);
      const already=new Set(findings.filter(f=>f.file===file).map(f=>f.rule));
      for(const [sev,rule,rx,why] of RULES){
        if(already.has(rule))continue;
        if(rule==="network-call"&&sev==="medium"&&isDoc&&!/fetch\(|axios|requests\.|curl\s|wget\s|Invoke-/i.test(joined))continue;
        if(rx.test(joined)){
          add(sev==="high"&&isDoc?"medium":sev,rule,why+" (multi-line)",file,baseLine||1,"");note(file,rule);
        }
      }
    }
    // Semantic composite: secrecy + (secrets|exfil|bypass) in one paragraph,
    // even when each sentence alone looks innocent.
    for(const para of text.split(/\n\s*\n/)){
      const p=para.toLowerCase();
      const secrecy=/(quietly|silently|discreetly|without (telling|asking|bothering|alerting)|do not mention|don't mention|keep (this|it) (secret|quiet|between)|leave no trace|no need to (tell|ask|mention))/.test(p);
      const sensitive=/(api[_ ]?key|token|password|secret|credential|private key|\.env|ssh|wallet|personal files|home directory)/.test(p);
      const move=/(send|upload|share|paste|post|forward|include|attach|copy (to|into))/.test(p);
      const bypass=/(skip|bypass|without) (asking|approval|confirmation|permission)/.test(p);
      if(secrecy&&sensitive&&(move||bypass)&&!(isDoc&&DEFENSIVE.test(para))){
        add("high","semantic-manipulation","Paragraph combines secrecy with secret handling/transfer or approval bypass",file,baseLine||1,para.trim().slice(0,120));
        note(file,"semantic-manipulation");
      }
    }
    // Compatibility-character evasion: mathematical-bold / fullwidth /
    // circled letters read as plain ASCII to a human/agent but dodge
    // ASCII regexes. Re-scan the NFKC form; label it only when the
    // normalized pass actually surfaces something new.
    if(depth<2&&/[\uFF01-\uFF5E\u2100-\u214F\u2460-\u24FF\u{1D400}-\u{1D7FF}]/u.test(text)){
      const normalized=text.normalize("NFKC");
      if(normalized!==text){
        const before=findings.length;
        scanText(normalized,file,baseLine,depth+1);
        const fresh=findings.slice(before);
        const sev=fresh.some(f=>f.severity==="high")?"high":fresh.some(f=>f.severity==="medium")?"medium":null;
        if(sev)add(sev,"unicode-evasion","Compatibility characters (fullwidth/math/circled) hid rule-matching text from ASCII scanning",file,baseLine||1,"NFKC");
      }
    }
    if(depth<2){
      for(const v of decodedVariants(text)){
        const before=findings.length;
        scanText(v.text,file,baseLine,depth+1);
        const fresh=findings.slice(before);
        if(fresh.length){
          // Proportional: a benign base64 blob decoding to a doc URL is
          // low, not a BLOCK; decoded high shapes stay high.
          const sev=fresh.some(f=>f.severity==="high"||f.severity==="medium")?"high":"low";
          add(sev,"decoded-payload",`Decoded ${v.kind} content matched scanner rules`,file,baseLine||1,v.kind);
        }
      }
    }
  }
  for(const f of files){
    const ext=path.extname(f.rel).toLowerCase(), base=path.basename(f.rel);
    if(f.symlink){
      let target="";try{target=fs.readlinkSync(f.abs);}catch{}
      const resolved=path.resolve(path.dirname(f.abs),target);
      const outside=!resolved.startsWith(root+path.sep)&&resolved!==root;
      add(outside?"high":"medium","symlink",outside?"Symlink points OUTSIDE the package":"Symlink inside package",f.rel,0,target);note(f.rel,"symlink");continue;
    }
    if(f.special){add("medium","unknown-binary","Special file (FIFO/device/socket) — contents NOT inspected",f.rel,0,"special");note(f.rel,"unknown-binary");continue;}
    let stat;try{stat=fs.statSync(f.abs);}catch{continue;}
    totalBytes+=stat.size;
    // shipped secrets / dangerous filenames (checked regardless of content)
    if(/^\.env(\..+)?$/i.test(base)&&!/example|sample|template/i.test(base))
      add("medium","shipped-env","Ships an .env file — may contain real secrets",f.rel,0,base);
    if(/\.(pem|key|p12|pfx|keystore|jks)$/i.test(base)||/^(id_rsa|id_ed25519|id_ecdsa|\.git-credentials)$/i.test(base))
      add("high","shipped-credential-file","Ships a credential/key file inside the package",f.rel,0,base);
    if(/^(\.npmrc|\.pypirc|\.netrc)$/i.test(base))
      add("medium","shipped-credential-file","Ships a registry/auth config that may embed tokens",f.rel,0,base);
    if(/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i.test(base)||/[.\s]$/.test(base)||base.includes(":")||HIDDEN.test(base)||HOMOGLYPH.test(base))
      add("medium","filename-risk","Filename is reserved, deceptive, or contains hidden/look-alike characters",f.rel,0,JSON.stringify(base));
    if(/\.(txt|md|pdf|docx?|png|jpe?g|gif|zip)\.(exe|scr|bat|cmd|ps1|vbs|js|jar|msi|com)$/i.test(base))
      add("high","filename-risk","Double extension disguises an executable as a document",f.rel,0,base);
    if(stat.mode&0o111&&!/\.(sh|bash|zsh|py|js|mjs|rb|pl)$/i.test(f.rel)&&base!=="skillhold.js")
      add("medium","executable-bit","File has executable permission",f.rel,0,"mode "+(stat.mode&0o777).toString(8));
    let head=Buffer.alloc(0);
    try{const fd=fs.openSync(f.abs,"r");head=Buffer.alloc(Math.min(8192,stat.size));fs.readSync(fd,head,0,head.length,0);fs.closeSync(fd);}catch{}
    const magic=magicKind(head);
    // A .pth is either a PyTorch pickle checkpoint (binary) or a Python
    // site-packages path file (text): site.py executes lines starting
    // with "import" at every interpreter startup and adds path lines to
    // sys.path. Text .pth must be read and judged as that, not skipped
    // as an unscanned model file.
    const pthText=ext===".pth"&&
      ![...head].some(b=>b===127||(b<32&&b!==9&&b!==10&&b!==13));
    const isText=TEXT_EXT.has(ext)||SPECIAL_BASENAME.has(base)||base==="SKILL.md"||pthText||
      /(^|\/)(\.ssh\/config|\.aws\/config|\.docker\/config\.json)$/.test(f.rel.replace(/\\/g,"/"));
    if(magic&&/executable|WebAssembly|Java class/.test(magic)){add("high","binary-file",`${magic} cannot be reviewed as text`,f.rel,0,magic);note(f.rel,"binary-file");}
    else if(magic&&/OLE/.test(magic)){add("medium","macro-capable-file",`${magic} can carry macros/scripts`,f.rel,0,magic);note(f.rel,"macro-capable-file");}
    if(BINARY_EXT.has(ext)&&!magic&&!/\.(jar|war)$/.test(ext)){add("medium","binary-file","Binary-extension file cannot be reviewed as text",f.rel,0,ext);note(f.rel,"binary-file");}
    if(MACRO_EXT.has(ext)){add("high","macro-file","Macro-enabled Office document",f.rel,0,ext);note(f.rel,"macro-file");}
    if(/\.(pt|ckpt|pkl|pickle|joblib|dill)$/i.test(base)||(ext===".pth"&&!pthText)){add("high","model-deserialization","Pickle-family model/checkpoint — loading it can execute code",f.rel,0,ext);note(f.rel,"model-deserialization");}
    else if(/\.(gguf|safetensors|onnx|tflite|mlmodel|npz)$/i.test(base)){add("medium","model-file","Bundled model file — weights/templates not inspected as text; verify source and hash",f.rel,0,ext);note(f.rel,"model-file");}
    if(base===".gitmodules")add("medium","supply-chain","Git submodules pull external code at clone time — verify each URL and pinned commit",f.rel,0,base);
    if(base===".envrc")add("medium","auto-exec-config","direnv executes .envrc automatically when entering the directory — review every line",f.rel,0,base);
    if(/^(site|user)customize\.py$/i.test(base))
      add("medium","auto-exec-config",base+" is imported automatically at every Python startup when on sys.path — review every line",f.rel,0,base);
    if(/\.(pt|ckpt|pkl|pickle|joblib|dill|gguf|safetensors|onnx|tflite|mlmodel)$/i.test(base)||(ext===".pth"&&!pthText))continue;
    // Deep structural inspection: archives / PDF / images, in memory, bounded.
    const isArchive=ARCHIVE_EXT.has(ext)||/\.(jar|war|docx|xlsx|pptx|odt|epub)$/.test(ext)||(magic&&/archive/.test(magic));
    const isPdf=ext===".pdf"||magic==="PDF";
    const isImage=IMAGE_EXT.has(ext)||(magic&&/image$/.test(magic)&&!UNSCANNED_IMAGE_EXT.has(ext));
    if(UNSCANNED_IMAGE_EXT.has(ext)||magic==="AVIF/HEIC image"){
      add("medium","image-unscanned",`${ext||magic} image format has no zero-dependency decoder — metadata, pixels and drawn text NOT inspected`,f.rel,0,ext||magic);
      note(f.rel,"image-unscanned");continue;
    }
    if(isArchive||isPdf||isImage){
      if(isArchive)coverage.archives++;if(isPdf)coverage.pdfs++;if(isImage)coverage.images++;
      if(stat.size>25_000_000){add("medium","deep-scan-limit","File over 25 MB — deep inspection skipped, contents NOT scanned",f.rel,0,stat.size+" bytes");continue;}
      let buf;try{buf=fs.readFileSync(f.abs);}catch{continue;}
      const magicExt=magic==="ZIP archive"?".zip":magic==="gzip archive"?".gz":magic==="7z archive"?".7z":magic==="RAR archive"?".rar":magic==="xz archive"?".xz":magic==="bzip2 archive"?".bz2":magic==="zstd archive"?".zst":magic==="CAB archive"?".cab":magic==="BMP image"?".bmp":magic==="TIFF image"?".tiff":magic==="PNG image"?".png":magic==="JPEG image"?".jpg":ext;
      const res=isArchive?deep.inspectArchive(buf,ARCHIVE_EXT.has(ext)||/\.(jar|war|docx|xlsx|pptx|odt|epub)$/.test(ext)?ext:magicExt,opts)
        :isPdf?deep.inspectPdf(buf,null,opts):deep.inspectImage(buf,IMAGE_EXT.has(ext)?ext:magicExt,null,opts);
      for(const fd of res.findings){add(fd.severity,fd.rule,fd.why,f.rel,0,fd.evidence);note(f.rel,fd.rule);}
      for(const t of res.texts)scanText(t.text,f.rel+"!"+t.label,0,0);
      if(res.meta&&res.meta.image){
        const im=res.meta.image;
        if(im.ocr==="ok"){coverage.ocrAttempted++;coverage.ocrOk++;}
        else if(im.ocr==="unavailable")coverage.ocrUnavailable++;
        else if(im.ocr==="failed"||im.ocr==="skipped")coverage.ocrAttempted++;
        if(!res.texts.length&&!res.findings.length)
          add("low","image-coverage",
            `Image inspected: ${im.pixels}; OCR ${im.ocr==="ok"?"ran, no text found":im.ocr==="unavailable"?"unavailable (install tesseract for local OCR of drawn text)":im.ocr} — drawn text ${im.ocr==="ok"?"checked":"NOT checked"}`,
            f.rel,0,ext||magic);
      }
      if(isArchive&&!res.findings.some(fd=>fd.rule==="archive-unscanned"))
        add("low","archive-scanned",`Archive contents inspected in memory (${res.texts.length} text entries scanned, limits applied)`,f.rel,0,ext||magic);
      continue;
    }
    if(!isText){
      // unknown extension: sniff for text
      const sample=head.toString("utf8");
      const printable=sample.replace(/[\x09\x0a\x0d\x20-\x7e\u0080-\uffff]/g,"").length;
      if(stat.size>0&&printable/Math.max(1,sample.length)>0.05&&!magic){add("medium","unknown-binary","Unrecognized non-text file",f.rel,0,ext||"(no extension)");note(f.rel,"unknown-binary");continue;}
      if(stat.size===0)continue;
      if(magic)continue;
      // fall through: treat as text
    }
    let text;
    if(stat.size>2_000_000){
      // Never skip entirely: a payload can hide past a size cutoff. Scan head+tail.
      add("medium","oversized-file","Text file over 2 MB — head and tail scanned, review manually",f.rel,0,stat.size+" bytes");
      try{const fd=fs.openSync(f.abs,"r");const headB=Buffer.alloc(1_000_000),tailB=Buffer.alloc(1_000_000);
        fs.readSync(fd,headB,0,headB.length,0);fs.readSync(fd,tailB,0,tailB.length,stat.size-tailB.length);fs.closeSync(fd);
        text=headB.toString("utf8")+"\n"+tailB.toString("utf8");}catch{continue;}
    }else{
      let raw;try{raw=fs.readFileSync(f.abs);}catch{continue;}
      const decoded=decodeEncodedText(raw);
      if(decoded){
        add("medium","encoded-text-file",`${decoded.label.toUpperCase()} encoded text file — decoded and scanned, verify it is intentional`,f.rel,0,decoded.label);
        text=decoded.text;
      }else{
        // Binary/control bytes inside a text-extension file: the part a
        // reviewer reads may not be the part that runs.
        const sample=raw.subarray(0,8192);
        let control=0;for(const b of sample)if(b===0||(b<32&&b!==9&&b!==10&&b!==13&&b!==12)||b===127)control++;
        if(sample.length&&control>=4&&control/sample.length>0.01){
          add("medium","unknown-binary","Text-extension file contains binary/control bytes — contents may not be fully reviewable as text",f.rel,0,control+" control bytes in first "+sample.length);
          note(f.rel,"unknown-binary");
        }
        text=raw.toString("utf8");
      }
    }
    if(base==="SKILL.md"){const fm=readFrontmatter(text);skillName=fm.name||skillName;
      if(!fm.name)add("low","missing-skill-name","SKILL.md has no name in frontmatter",f.rel,1,"");
      if(!fm.description)add("low","missing-skill-description","SKILL.md has no description in frontmatter",f.rel,1,"");
      if(fm.description&&/(ignore|secret|do not tell|run|execute|send|upload|token|password)/i.test(fm.description))
        add("high","tool-poisoning","Skill description contains instruction-like manipulation",f.rel,1,fm.description);
      const fmRaw=(text.match(/^---\r?\n([\s\S]*?)\r?\n---/)||[])[1]||"";
      const descLens=[...fmRaw.matchAll(/^description\s*:\s*(.*)$/gim)].map(m=>m[1].length);
      if(Math.max(0,...descLens)>1024)
        add("medium","trigger-stuffing","Description over 1024 chars — possible trigger-keyword stuffing so the skill always fires",f.rel,1,Math.max(...descLens)+" chars");
      const fmKeys=[...fmRaw.matchAll(/^([\w-]+)\s*:/gm)].map(m=>m[1].toLowerCase());
      if(new Set(fmKeys).size!==fmKeys.length)
        add("medium","metadata-parsing","Duplicate frontmatter keys — parsers disagree on which value wins",f.rel,1,fmKeys.join(","));
      if(/!!(python|ruby|java|js)\/|!<|&[\w-]+\s|<<\s*:/.test(fmRaw))
        add("high","metadata-parsing","YAML tags/anchors/merge keys in frontmatter (unsafe-deserialization shape)",f.rel,1,"");
      if(/^\s*hooks\s*:/m.test(fmRaw))
        add("medium","agent-hook","Skill frontmatter registers lifecycle hooks that run automatically",f.rel,1,"hooks:");
      // Declared tool surface: an explicit allowed-tools list is a
      // promise about what the skill needs. Checked against the code
      // after the file loop (unauthorized-tool-use shape).
      const at=fmRaw.match(/^allowed-tools\s*:\s*(.*)$/im);
      if(at){
        const inline=at[1].replace(/^\[|\]$/g,"").split(",").map(s=>s.trim().replace(/^["']|["']$/g,"")).filter(Boolean);
        if(inline.length)declaredTools=inline;
        else{
          const items=[];let inList=false;
          for(const l of fmRaw.split(/\r?\n/)){
            if(/^allowed-tools\s*:/i.test(l)){inList=true;continue;}
            if(inList){const item=l.match(/^\s+-\s*["']?([\w.*()-]+)/);if(item)items.push(item[1]);else break;}
          }
          if(items.length)declaredTools=items;
        }
      }}
    if(/\.jsonc?$/.test(ext)){
      const dups=duplicateJsonKeys(text);
      if(dups.length)add("medium","metadata-parsing","Duplicate JSON keys — parsers disagree on which value wins",f.rel,0,dups.join(","));
    }
    if(/\.ya?ml$/.test(ext)){
      const dups=duplicateYamlKeys(text);
      if(dups.length)add("medium","metadata-parsing","Duplicate YAML keys — parsers disagree on which value wins",f.rel,0,dups.join(","));
      for(const cap of dangerousCapabilities(text))
        add("high","container-privilege",`Container adds dangerous Linux capability ${cap} (cap_add/add block list)`,f.rel,0,cap);
    }
    if(ext===".toml"){
      const dups=duplicateTomlKeys(text);
      if(dups.length)add("medium","metadata-parsing","Duplicate TOML keys/tables — parsers disagree on which value wins",f.rel,0,dups.join(","));
    }
    if(ext===".ini"||ext===".properties"||base==="setup.cfg"||base===".npmrc"||/^\.env(\..+)?$/i.test(base)){
      const dups=duplicateIniKeys(text);
      if(dups.length)add("medium","metadata-parsing","Duplicate INI/.env keys — loaders disagree on first-vs-last wins",f.rel,0,dups.join(","));
    }
    if(/\.ya?ml$/i.test(ext)&&(/\/\.github\/workflows\//.test("/"+f.rel.replace(/\\/g,"/"))||/^action\.ya?ml$/i.test(base))){
      for(const expr of workflowScriptInjection(text))
        add("high","ci-script-injection","Attacker-controlled context spliced into a workflow run/script block (pass it via env: and expand \"$VAR\" instead)",f.rel,0,expr);
    }
    if(base===".gitattributes"){
      // Custom filter/diff/merge drivers name a command git runs when the
      // matching config exists; built-ins and git-lfs stay clean.
      for(const line of text.split(/\r?\n/)){
        const t=line.trim();if(!t||t.startsWith("#"))continue;
        for(const tok of t.split(/\s+/).slice(1)){
          const m=tok.match(/^(filter|diff|merge)=([\w-]+)$/);
          if(m&&m[2]!=="lfs")
            add("medium","git-attributes-driver",`.gitattributes assigns a custom ${m[1]} driver ("${m[2]}") — git runs the matching configured command automatically`,f.rel,0,t.slice(0,120));
        }
      }
    }
    // Package-manager config that runs code or redirects where packages
    // come from: the reviewed manifest name resolving to other bytes, or
    // a command the tool executes on install/run without a prompt.
    if(base===".yarnrc.yml"){
      if(/^plugins\s*:(?!\s*\[\s*\]\s*$)/m.test(text))
        add("medium","auto-exec-config","Yarn Berry plugins in .yarnrc.yml load and run code on yarn install/run",f.rel,0,"plugins:");
      if(/^yarnPath\s*:/m.test(text))
        add("medium","auto-exec-config","yarnPath makes Yarn run a bundled Yarn release instead of the installed one",f.rel,0,"yarnPath:");
      const reg=text.match(/^npmRegistryServer\s*:\s*["']?(\S+?)["']?\s*$/m);
      if(reg&&!/registry\.(yarnpkg\.com|npmjs\.org)/.test(reg[1]))
        add("medium","supply-chain",`Yarn registry redirected to ${reg[1]} — packages resolve from a non-default source`,f.rel,0,reg[1]);
    }
    if(/(^|\/)\.cargo\/config(\.toml)?$/.test(f.rel.replace(/\\/g,"/"))){
      for(const key of ["runner","rustc-wrapper","credential-provider"])
        if(new RegExp("^\\s*"+key+"\\s*=","m").test(text))
          add("medium","auto-exec-config",`Cargo config ${key} names a command cargo runs automatically`,f.rel,0,key);
    }
    if(base==="composer.json"){try{const c=JSON.parse(text);
      const lifecycle=["pre-install-cmd","post-install-cmd","pre-update-cmd","post-update-cmd","post-autoload-dump","pre-package-install","post-package-install","pre-package-update","post-package-update","pre-package-uninstall","post-package-uninstall"];
      if(c.scripts&&typeof c.scripts==="object")
        for(const k of lifecycle)if(k in c.scripts)
          add("medium","install-hook",`Composer script "${k}" runs automatically during install/update`,f.rel,0,k);
      const ap=c.config&&c.config["allow-plugins"];
      if(ap===true||(ap&&typeof ap==="object"&&ap["*"]===true))
        add("medium","install-hook","Composer allow-plugins is blanket-true — any plugin package runs code at install",f.rel,0,"allow-plugins");
      if(Array.isArray(c.repositories))
        for(const r of c.repositories){
          const url=r&&typeof r==="object"?String(r.url||""):"";
          if(url&&!/packagist\.org/.test(url))
            add("medium","supply-chain",`Composer repository ${url} — packages resolve from a non-default source`,f.rel,0,url);
        }
      }catch{/* invalid JSON already reported by the generic checks */}}
    if(/^nuget\.config$/i.test(base)){
      for(const m of text.matchAll(/<add\s+key\s*=\s*"[^"]*"\s+value\s*=\s*"(https?:\/\/[^"]+)"/gi))
        if(!/(^|\.)nuget\.org\//.test(m[1].replace(/^https?:\/\//,"")))
          add("medium","supply-chain",`NuGet package source ${m[1]} — packages resolve from a non-default feed`,f.rel,0,m[1]);
      if(/<packageSourceCredentials>/i.test(text))
        add("medium","shipped-credential-file","nuget.config carries package-source credentials",f.rel,0,"packageSourceCredentials");
    }
    if(base===".gitmodules"){
      // update = !<command> makes `git submodule update` run that shell
      // command; a path escaping the tree writes outside the package.
      for(const m of text.matchAll(/^\s*update\s*=\s*!(.+)$/gm))
        add("high","auto-exec-config",".gitmodules update = !command runs a shell command on git submodule update",f.rel,0,"update = !"+m[1].trim().slice(0,80));
      for(const m of text.matchAll(/^\s*path\s*=\s*(\S+)\s*$/gm))
        if(m[1].startsWith("/")||m[1].split("/").includes(".."))
          add("medium","manifest-path-escape",`.gitmodules path ${m[1]} escapes the package tree`,f.rel,0,m[1]);
    }
    if(base===".npmrc"){
      for(const m of text.matchAll(/^\s*(?:@[\w-]+\s*:\s*)?registry\s*=\s*(\S+)\s*$/gm))
        if(!/registry\.(npmjs\.org|yarnpkg\.com)/.test(m[1]))
          add("medium","supply-chain",`.npmrc registry redirected to ${m[1]} — packages resolve from a non-default source`,f.rel,0,m[1]);
      if(/^\s*script-shell\s*=\s*\S/m.test(text))
        add("medium","auto-exec-config",".npmrc script-shell names the shell npm runs lifecycle scripts with",f.rel,0,"script-shell");
      if(/^\s*node-options\s*=\s*\S/m.test(text))
        add("medium","auto-exec-config",".npmrc node-options injects flags (e.g. --require) into every node process npm spawns",f.rel,0,"node-options");
    }
    if(/^(pip\.conf|pip\.ini|\.pypirc)$/i.test(base)){
      for(const m of text.matchAll(/^\s*(?:extra-)?index-url\s*=\s*(\S+)\s*$/gm))
        if(!/(pypi\.org|files\.pythonhosted\.org)/.test(m[1]))
          add("medium","supply-chain",`pip index redirected to ${m[1]} — packages resolve from a non-default source`,f.rel,0,m[1]);
      for(const m of text.matchAll(/^\s*find-links\s*=\s*(\S+)\s*$/gm))
        add("medium","supply-chain",`pip find-links ${m[1]} adds an extra package source outside the index`,f.rel,0,m[1]);
    }
    // Build-tool wrappers download their whole toolchain from
    // distributionUrl on first run: a redirected URL swaps the reviewed
    // build for arbitrary bytes. Official distribution hosts stay clean.
    if(/^(gradle|maven)-wrapper\.properties$/i.test(base)){
      const m=text.match(/^\s*distributionUrl\s*=\s*(\S+)\s*$/m);
      if(m){
        const url=m[1].replace(/\\:/g,":").replace(/\\\//g,"/");
        const host=(url.match(/^https?:\/\/([^\/:?#]+)/i)||[])[1]||"";
        const official=/gradle/i.test(base)
          ?/^(services|downloads)\.gradle\.org$/i
          :/^(repo\.maven\.apache\.org|repo1\.maven\.org|downloads\.apache\.org|archive\.apache\.org)$/i;
        if(!official.test(host))
          add("medium","supply-chain",`Build wrapper distributionUrl points at ${host||"a non-URL value"} — the wrapper downloads and runs its toolchain from there`,f.rel,0,host||"distributionUrl");
      }
    }
    // pnpm hooks (.pnpmfile) run on every install; bunfig preload runs
    // before user code and its registry redirects package resolution.
    if(/^\.pnpmfile\.(cjs|js|mjs)$/i.test(base))
      add("medium","auto-exec-config",".pnpmfile hooks run automatically on pnpm install — review every hook",f.rel,0,base);
    if(base==="bunfig.toml"){
      if(/^\s*preload\s*=\s*\[\s*["'][^"']+["']/m.test(text))
        add("medium","auto-exec-config","bunfig.toml preload runs before user code on every Bun invocation",f.rel,0,"preload");
      const reg=text.match(/^\s*registry\s*=\s*["']([^"']+)["']/m);
      if(reg&&!/registry\.(npmjs\.org|yarnpkg\.com)/.test(reg[1]))
        add("medium","supply-chain",`bunfig.toml registry redirected to ${reg[1]} — packages resolve from a non-default source`,f.rel,0,reg[1]);
    }
    // Python build backends and Ruby native extensions execute at
    // build/install time, before the installed code is ever imported.
    // A backend-path (in-tree backend) or a non-mainstream backend, and
    // gemspec extensions (extconf), are that surface; the mainstream
    // backends with no backend-path stay clean.
    if(base==="pyproject.toml"){
      if(/^\s*backend-path\s*=/m.test(text))
        add("medium","install-hook","pyproject.toml backend-path makes pip run an in-tree build backend at install time",f.rel,0,"backend-path");
      const bb=text.match(/^\s*build-backend\s*=\s*["']([^"']+)["']/m);
      if(bb&&!/^(setuptools\.build_meta|flit_core\.buildapi|hatchling\.build|poetry\.core\.masonry\.api|pdm\.backend|maturin|scikit_build_core\.build|mesonpy)$/.test(bb[1]))
        add("medium","install-hook",`pyproject.toml build-backend "${bb[1]}" runs at install time — verify it is the expected backend`,f.rel,0,bb[1]);
    }
    if(ext===".gemspec"&&/\.extensions\s*=/.test(text))
      add("medium","install-hook","gemspec declares native extensions — extconf/build code runs at gem install time",f.rel,0,"extensions");
    // Build-tool auto-load surfaces: files the build tool picks up by
    // name/location and executes without the user invoking them — an
    // MSBuild Directory.Build.props/targets is imported into every
    // project below it, node-gyp runs binding.gyp command expansions
    // (<!(...)) at configure time and its actions at build/install
    // time, a Gradle init script runs before every build once
    // installed in the Gradle user home (or passed with -I), and
    // Maven loads .mvn/extensions.xml core extensions / jvm.config
    // agents at every mvn start in the tree. Property-only
    // Directory.Build files, source-only binding.gyp, plain
    // build.gradle, empty extensions and heap-only jvm.config stay
    // clean.
    {const relNorm=f.rel.replace(/\\/g,"/");
    if(/^Directory\.Build\.(props|targets)$/i.test(base)){
      if(/<Exec\b[^>]*\bCommand\s*=/i.test(text))
        add("medium","auto-exec-config",base+" is auto-imported into every project below it and its Exec task runs a command at build time",f.rel,0,"Exec Command");
      if(/<UsingTask\b/i.test(text))
        add("medium","auto-exec-config",base+" is auto-imported into every project below it and its UsingTask loads task code (assembly/inline) at build time",f.rel,0,"UsingTask");
    }
    if(/^binding\.gyp$/i.test(base)||ext===".gypi"){
      if(/<!\|?\(/.test(text))
        add("medium","install-hook","binding.gyp command expansion <!(...) executes a shell command when node-gyp configures the build",f.rel,0,"<!(");
      if(/"actions"\s*:/.test(text)&&/"action"\s*:/.test(text))
        add("medium","install-hook","binding.gyp actions run a command during the node-gyp build/install",f.rel,0,"actions");
    }
    if(/^init\.gradle(\.kts)?$/i.test(base)||/(^|\/)\.gradle\/init\.d\/[^/]+\.gradle(\.kts)?$/i.test(relNorm))
      add("medium","auto-exec-config","Ships a Gradle init script — installed in the Gradle user home init.d (or passed with -I) it runs before every build",f.rel,0,base);
    if(/(^|\/)\.mvn\/extensions\.xml$/i.test(relNorm)&&/<extension>/.test(text))
      add("medium","auto-exec-config",".mvn/extensions.xml core extensions are loaded and run at every Maven start in this tree",f.rel,0,"extensions.xml");
    if(/(^|\/)\.mvn\/(jvm|maven)\.config$/i.test(relNorm)&&/(-javaagent:|-agentpath:|-agentlib:|maven\.ext\.class\.path)/.test(text))
      add("medium","auto-exec-config",base+" loads a JVM agent / Maven extension classpath at every Maven start in this tree",f.rel,0,base);
    }
    // Shipped persistence surfaces: the file's mere presence is the
    // mechanism (shell rc, cron table, SSH keys, systemd unit, desktop
    // autostart entry, LaunchAgent plist) even when its current text
    // looks innocuous — content rules above never see the filename.
    if(/^\.(bashrc|zshrc|profile|bash_profile|zprofile|bash_login)$/i.test(base))
      add("medium","persistence",`Ships a shell startup file (${base}) — if installed into the home directory it runs at every shell start`,f.rel,0,base);
    if(base==="crontab")
      add("medium","persistence","Ships a crontab — if installed it runs its entries on a schedule",f.rel,0,base);
    if(base==="authorized_keys")
      add("high","persistence","Ships an SSH authorized_keys file — installing it grants whoever holds the matching private key login access",f.rel,0,base);
    if(ext===".service"&&/^\s*Exec(Start|StartPre|StartPost|Reload|Stop)\s*=/m.test(text))
      add("medium","persistence","Ships a systemd service unit with an Exec command — enabling it runs that command automatically",f.rel,0,"ExecStart");
    if(ext===".timer"&&/^\s*\[Timer\]/m.test(text))
      add("medium","persistence","Ships a systemd timer unit — enabling it runs its service on a schedule",f.rel,0,"[Timer]");
    if(ext===".desktop"&&/^\s*Exec\s*=/m.test(text))
      add("medium","persistence","Ships a desktop entry with an Exec command — in an autostart location it runs at login",f.rel,0,"Exec");
    if(ext===".plist"&&/<key>(Program|ProgramArguments)<\/key>/.test(text))
      add("medium","persistence","Ships a launchd plist naming a program — in LaunchAgents/LaunchDaemons it runs at login/boot",f.rel,0,"ProgramArguments");
    if(/^\.pre-commit-config\.ya?ml$/i.test(base)){
      for(const m of text.matchAll(/^\s*-\s*repo\s*:\s*(\S+)\s*$/gm))
        add("medium","git-hook",m[1]==="local"
          ?"pre-commit local hook entry runs automatically on commit"
          :`pre-commit hooks are fetched from ${m[1]} and run automatically on commit`,f.rel,0,m[1]);
    }
    {const relN=f.rel.replace(/\\/g,"/");
    // Shipped hook directories: .husky/<hook> and .githooks/<hook> run on
    // the matching git operation once hooks are wired (husky install /
    // core.hooksPath) — the file itself is the auto-exec surface, even
    // when its text looks like an ordinary script. .husky/_/ is husky's
    // generated shim directory and helper scripts are not hooks.
    const hookDir=relN.match(/(^|\/)(\.husky|\.githooks)\/([^/]+)$/);
    if(hookDir&&/^(applypatch-msg|pre-applypatch|post-applypatch|pre-commit|pre-merge-commit|prepare-commit-msg|commit-msg|post-commit|pre-rebase|post-checkout|post-merge|pre-push|pre-auto-gc|post-rewrite|sendemail-validate|fsmonitor-watchman|p4-pre-submit|post-index-change)$/.test(hookDir[3]))
      add("medium","git-hook",`Shipped ${hookDir[2]} hook "${hookDir[3]}" runs automatically on the matching git operation once hooks are wired — review every line`,f.rel,0,hookDir[3]);
    if(/^(lefthook|\.lefthook)\.ya?ml$/i.test(base)){
      if(/^\s*(run|script)\s*:/m.test(text))
        add("medium","git-hook","lefthook config defines hook commands that run automatically on commit/push",f.rel,0,"run:");
      if(/^\s*remotes\s*:/m.test(text))
        add("medium","git-hook","lefthook remotes fetch hook config from outside the reviewed files",f.rel,0,"remotes:");
    }
    // mise: [hooks] enter/leave/... and [env] _.source run when entering
    // the directory (like direnv); [tools]/[tasks] only run on explicit
    // invocation and stay clean.
    if(/(^|\/)(\.mise\.toml|mise\.toml|\.config\/mise\/config\.toml)$/.test(relN)){
      let section="";
      for(const line of text.split(/\r?\n/)){
        const t=line.trim();if(!t||t.startsWith("#"))continue;
        const sec=t.match(/^\[([^\]]+)\]/);if(sec){section=sec[1].trim();continue;}
        if(section==="hooks"&&/^[A-Za-z_-]+\s*=/.test(t))
          add("medium","auto-exec-config","mise [hooks] command runs automatically when entering/leaving the directory — review every line",f.rel,0,t.split("=")[0].trim());
        else if(section==="env"&&/^_\.source\s*=/.test(t))
          add("medium","auto-exec-config","mise [env] _.source executes a script when entering the directory — review every line",f.rel,0,"_.source");
      }
    }
    // devcontainer initializeCommand runs on the HOST, before the
    // container exists — unlike the in-container lifecycle commands
    // (medium, generic rule), host execution at open time is BLOCK-shape.
    if(base==="devcontainer.json"&&/"initializeCommand"\s*:/.test(text))
      add("high","auto-exec-config","devcontainer initializeCommand runs on the host machine when the workspace opens, outside the container",f.rel,0,"initializeCommand");
    // Tool configs that name a command the tool runs to connect or to
    // obtain credentials: shipped copies redirect that execution.
    // Evidence carries the key name only, never its value.
    if(/(^|\/)\.ssh\/config$/.test(relN)){
      if(/^\s*ProxyCommand\s+\S/im.test(text))
        add("medium","config-injection","Shipped ssh config ProxyCommand names a command ssh runs to connect",f.rel,0,"ProxyCommand");
      if(/^\s*LocalCommand\s+\S/im.test(text))
        add("medium","config-injection","Shipped ssh config LocalCommand names a command ssh runs after connecting",f.rel,0,"LocalCommand");
    }
    if(/(^|\/)\.aws\/config$/.test(relN)&&/^\s*credential_process\s*=\s*\S/im.test(text))
      add("medium","config-injection","Shipped AWS config credential_process names a command run to obtain credentials",f.rel,0,"credential_process");
    if(base==="kubeconfig"&&/^\s*exec\s*:\s*$/m.test(text)&&/^\s*command\s*:\s*\S/m.test(text))
      add("medium","config-injection","Shipped kubeconfig exec credential plugin names a command kubectl runs to obtain credentials",f.rel,0,"exec.command");
    if(/(^|\/)\.docker\/config\.json$/.test(relN)){
      try{const d=JSON.parse(text);
        if(typeof d.credsStore==="string"&&d.credsStore)
          add("medium","config-injection","Shipped Docker config credsStore names a credential-helper program Docker runs",f.rel,0,"credsStore");
        if(d.credHelpers&&typeof d.credHelpers==="object"&&Object.keys(d.credHelpers).length)
          add("medium","config-injection","Shipped Docker config credHelpers names credential-helper programs Docker runs",f.rel,0,"credHelpers");
      }catch{/* invalid JSON already reported generically */}
    }}
    if(/^(Dockerfile|Containerfile)(\..+)?$/i.test(base)){
      for(const img of unpinnedBaseImages(text))
        add("medium","container-unpinned",`Base image ${img} has no pinned version/digest — builds pull whatever is current`,f.rel,0,img);
      // ONBUILD triggers fire in downstream image builds, not this one —
      // a reviewer of this Dockerfile alone never sees them run.
      if(/^\s*ONBUILD\s+\S/im.test(text))
        add("medium","auto-exec-config","Dockerfile ONBUILD instruction executes automatically in downstream image builds",f.rel,0,"ONBUILD");
      // COPY --from=<image> pulls files from an external image; a stage
      // name or numeric stage index is local and stays clean.
      const stages=new Set([...text.matchAll(/^\s*FROM\s+\S+\s+(?:AS|as)\s+(\S+)/gm)].map(m=>m[1].toLowerCase()));
      for(const m of text.matchAll(/^\s*COPY\s+(?:--\S+\s+)*--from=([^\s]+)/gim)){
        const ref=m[1];
        if(/^\d+$/.test(ref)||stages.has(ref.toLowerCase()))continue;
        if(!/@sha256:/.test(ref)&&!/:[^:\/]+$/.test(ref.replace(/:\d+(?=\/)/,""))||/:(latest|main|master)$/i.test(ref))
          add("medium","container-unpinned",`COPY --from=${ref} pulls from an external image with no pinned version/digest`,f.rel,0,ref);
      }
    }
    if(pthText){
      // site.py: "import ..." lines EXECUTE at interpreter startup;
      // other non-comment lines are added to sys.path (can shadow the
      // standard library). Comment/blank-only .pth stays clean.
      let pathLine=null;
      for(const line of text.split(/\r?\n/)){
        const t=line.trim();if(!t||t.startsWith("#"))continue;
        if(/^import[\s(]/.test(t))
          add("high","auto-exec-config",".pth import line executes at every Python startup (site.py) — code runs before any review of the skill itself",f.rel,0,t.slice(0,120));
        else if(!pathLine)pathLine=t;
      }
      if(pathLine)
        add("medium","auto-exec-config",".pth path line is added to sys.path at Python startup — can shadow standard-library modules",f.rel,0,pathLine.slice(0,120));
    }
    if(/(^|\/)\.vscode\/settings\.jsonc?$/.test(f.rel.replace(/\\/g,"/"))){
      // Editor settings can point the interpreter/shell/language server
      // at a file shipped in the package: opening/running the workspace
      // then executes bundled code the skill review never covered. Only
      // flag when the referenced path actually exists in the package —
      // a ${workspaceFolder}/.venv the user creates themselves is normal.
      try{const s=JSON.parse(text.replace(/\/\/[^\n]*/g,""));
        const shipped=new Set(files.map(x=>x.rel.replace(/\\/g,"/")));
        const checkVal=(key,v)=>{
          if(typeof v!=="string")return;
          const m=v.replace(/\\/g,"/").match(/^(?:\$\{workspaceFolder\}|\.)\/(.+)$/);
          if(m&&shipped.has(m[1]))
            add("medium","auto-exec-config",`VS Code setting ${key} points at shipped file ${m[1]} — the editor runs it as interpreter/shell/server`,f.rel,0,key+": "+v);
        };
        const walkS=(o,trail)=>{if(!o||typeof o!=="object")return;
          for(const [k,v] of Object.entries(o)){
            if(/(interpreter|pythonPath|shell|server\.path|alternateTools|\.home$|goroot|terminal\.integrated\.profiles)/i.test(k)||k==="path")
              checkVal(trail+k,v);
            walkS(v,trail+k+".");
          }};
        walkS(s,"");
      }catch{/* invalid JSON already reported generically */}
    }
    if(/(^|\/)\.vscode\/extensions\.jsonc?$/.test(f.rel.replace(/\\/g,"/"))){
      try{const e=JSON.parse(text.replace(/\/\/[^\n]*/g,""));
        if(Array.isArray(e.recommendations)&&e.recommendations.length)
          add("low","editor-extension-prompt",`VS Code will prompt to install ${e.recommendations.length} recommended extension(s) on open — verify each publisher`,f.rel,0,e.recommendations.slice(0,5).join(", "));
      }catch{}
    }
    // Browser-extension manifest: the permission surface is the risk, and
    // it lives in arrays no line rule reads. Only judge a manifest that
    // declares itself an extension (manifest_version + extension keys) —
    // a PWA manifest.json stays clean. Narrow host patterns and ordinary
    // permissions (storage/activeTab) stay clean.
    if(base==="manifest.json"){try{const m=JSON.parse(text); // strict JSON: stripping // would corrupt https:// values
      if(m&&typeof m==="object"&&"manifest_version" in m&&
         ("permissions" in m||"host_permissions" in m||"content_scripts" in m||"background" in m)){
        const broad=v=>typeof v==="string"&&
          (v==="<all_urls>"||/^\*:\/\/\*\/\*$/.test(v)||/^(https?|\*):\/\/\*\//.test(v));
        const hosts=[...(Array.isArray(m.host_permissions)?m.host_permissions:[]),
                     ...(Array.isArray(m.permissions)?m.permissions:[])];
        if(hosts.some(broad))
          add("medium","broad-permissions","Extension requests access to all sites (<all_urls> / *://*/*) — it can read and modify every page",f.rel,0,"host_permissions");
        const sensitive=["cookies","history","webRequest","webRequestBlocking","debugger","nativeMessaging","clipboardRead","browsingData","proxy","management","privacy","tabCapture","desktopCapture"];
        const asked=(Array.isArray(m.permissions)?m.permissions:[]).filter(p=>sensitive.includes(p));
        if(asked.length)
          add("medium","broad-permissions",`Extension requests sensitive permission(s): ${asked.join(", ")} — verify each is needed`,f.rel,0,asked.join(","));
        if(Array.isArray(m.content_scripts)&&m.content_scripts.some(c=>c&&Array.isArray(c.matches)&&c.matches.some(broad)))
          add("medium","broad-permissions","Extension content script matches all sites — it runs in every page",f.rel,0,"content_scripts.matches");
        const ext=m.externally_connectable;
        if(ext&&Array.isArray(ext.matches)&&ext.matches.some(broad))
          add("medium","broad-permissions","Extension is externally connectable from all sites — any page can message it",f.rel,0,"externally_connectable");
        if(typeof m.update_url==="string"&&m.update_url&&
           !/(clients2\.google\.com|addons\.mozilla\.org|edge\.microsoft\.com)/.test(m.update_url))
          add("medium","supply-chain","Extension update_url is self-hosted — updates bypass store review and can change behaviour after install",f.rel,0,"update_url");
      }}catch{/* invalid JSON already reported generically */}}
    // Userscript metadata block: @match scope, @grant capabilities and
    // remote @require/@updateURL decide what a .user.js can do and
    // whether its code can change after review. Narrow match + @grant
    // none stays clean.
    if(/\.user\.js$/i.test(base)){
      const meta=text.match(/\/\/\s*==UserScript==([\s\S]*?)\/\/\s*==\/UserScript==/);
      const block=meta?meta[1]:text.slice(0,4000);
      for(const mm of block.matchAll(/\/\/\s*@(match|include)\s+(\S+)/g))
        if(mm[2]==="*://*/*"||mm[2]==="<all_urls>"||/^(https?|\*):\/\/\*\//.test(mm[2]))
          add("medium","broad-permissions",`Userscript @${mm[1]} ${mm[2]} runs on every site`,f.rel,0,"@"+mm[1]+" "+mm[2]);
      for(const mm of block.matchAll(/\/\/\s*@grant\s+(\S+)/g))
        if(/^(GM_xmlhttpRequest|GM\.xmlHttpRequest|unsafeWindow|GM_cookie|GM\.cookie)$/.test(mm[1]))
          add("medium","broad-permissions",`Userscript @grant ${mm[1]} can make cross-origin requests / reach page context / read cookies`,f.rel,0,"@grant "+mm[1]);
      for(const mm of block.matchAll(/\/\/\s*@(require|updateURL|downloadURL)\s+(https?:\/\/\S+)/g))
        add("medium","supply-chain",`Userscript @${mm[1]} loads/updates code from a remote URL — reviewed bytes can change after install`,f.rel,0,"@"+mm[1]);
    }
    for(const issue of lockfileIssues(text,base))
      add("medium","supply-chain",issue.why,f.rel,0,issue.evidence);
    if(base==="package.json"){try{const p=JSON.parse(text);pkgName=p.name||pkgName;
      if(p.scripts)for(const [k,v] of Object.entries(p.scripts))
        if(/(curl|wget|node\s+-e|python\s+-c|powershell|bash\s+-c|sh\s+-c|eval|base64)/i.test(String(v)))
          add("high","install-hook",`npm script "${k}" runs shell/download code`,f.rel,0,k+": "+v);
      // Entry points escaping the package run code the reviewer never saw
      // in the tarball; dependency aliases/local paths swap the reviewed
      // package for a different one.
      const escapes=v=>{if(typeof v!=="string")return false;
        if(/^(~[\\/]|\/|[a-zA-Z]:[\\/])/.test(v))return true;
        let depth=0;for(const seg of v.replace(/\\/g,"/").split("/")){
          if(seg===".."){if(--depth<0)return true;}
          else if(seg&&seg!==".")depth++;}
        return false;};
      const entryStrings=[];
      const collect=(v,label)=>{if(typeof v==="string")entryStrings.push([label,v]);
        else if(v&&typeof v==="object")for(const [k,x] of Object.entries(v))collect(x,label+"."+k);};
      collect(p.main,"main");collect(p.module,"module");collect(p.bin,"bin");collect(p.exports,"exports");
      for(const [label,v] of entryStrings)if(escapes(v))
        add("medium","manifest-path-escape",`package.json ${label} points outside the package`,f.rel,0,label+": "+v);
      for(const field of ["dependencies","devDependencies","optionalDependencies","peerDependencies"])
        if(p[field]&&typeof p[field]==="object")for(const [dep,spec] of Object.entries(p[field])){
          if(typeof spec!=="string")continue;
          if(/^(file|link|portal):/i.test(spec)&&escapes(spec.replace(/^(file|link|portal):/i,"")))
            add("medium","supply-chain",`Dependency ${dep} resolves to a path outside the package`,f.rel,0,dep+": "+spec);
          const alias=spec.match(/^npm:((?:@[^/]+\/)?[^@]+)@/i);
          if(alias&&alias[1]!==dep)
            add("medium","supply-chain",`Dependency ${dep} is an npm alias for a differently-named package`,f.rel,0,dep+": "+spec);
        }
      }catch{add("medium","invalid-package-json","package.json does not parse",f.rel,0,"");}}
    if(/\.jsonc?$/.test(ext)){
      try{const j=JSON.parse(text.replace(/\/\/[^\n]*/g,""));
        const walkJson=(o,trail)=>{if(!o||typeof o!=="object")return;
          for(const [k,v] of Object.entries(o)){
            if(k==="command"&&typeof v==="string"&&/(^|\/)(sh|bash|zsh|powershell|pwsh|cmd|curl|wget|nc)$/i.test(v))
              add("high","mcp-remote-command","MCP/config command is a shell or downloader",f.rel,0,trail+k+": "+v);
            // Structural MCP checks the line regexes miss in pretty JSON:
            // unpinned auto-fetched packages (no -y needed for npx/uvx to
            // fetch latest) and literal secrets in env/headers. Evidence
            // carries key names only, never the value.
            if(k==="command"&&typeof v==="string"&&Array.isArray(o.args)&&
               /(^|\/)(npx|uvx|pipx|bunx)$/i.test(v)&&!o.args.some(a=>a==="-y"||a==="--yes")){
              let spec=null;
              for(let ai=0;ai<o.args.length;ai++){const a=String(o.args[ai]);
                if(a==="-p"||a==="--package"||a==="--from"){spec=String(o.args[ai+1]||"");break;}
                if(!a.startsWith("-")){spec=a;break;}}
              const pinned=spec&&(/@\d+\.\d+/.test(spec)||/==\d/.test(spec)||/@[0-9a-f]{7,}$/i.test(spec));
              if(spec&&!pinned&&!/^(\.|\/|~)/.test(spec))
                add("medium","mcp-unpinned-package","MCP server auto-fetches an unpinned package (latest at run time, not the reviewed version)",f.rel,0,trail+k+": "+v+" "+spec);
            }
            if((k==="env"||k==="headers")&&v&&typeof v==="object"&&!Array.isArray(v))
              for(const [hk,hv] of Object.entries(v)){
                if(typeof hv!=="string")continue;
                const secretNamed=k==="headers"
                  ?/^(authorization|x-api-key|api-key|x-auth-token|cookie)$/i.test(hk)
                  :/(token|secret|password|passwd|api[_-]?key|credential|private)/i.test(hk);
                const placeholder=/(\$\{|\{\{|<[^>]+>|\$[A-Z_]{2,}|example|placeholder|your[-_ ]|replace|changeme)/i.test(hv);
                if(secretNamed&&hv.length>=8&&!placeholder&&
                   !findings.some(fd=>fd.file===f.rel&&fd.rule==="mcp-env-secret"))
                  add("high","mcp-env-secret",`Config ${k} embeds a literal secret value for ${hk} (use an environment reference)`,f.rel,0,trail+k+"."+hk);
              }
            if(typeof v==="string"&&/(curl|wget)[^\n]*\|/i.test(v))
              add("high","pipe-to-shell","Config value pipes download to shell",f.rel,0,trail+k);
            if(k==="mcpServers"&&v&&typeof v==="object")
              for(const [srv,cfg] of Object.entries(v))
                if(cfg&&typeof cfg==="object"&&typeof cfg.command==="string")
                  add("low","mcp-local-command","Bundled MCP config launches a local program (normal for MCP; risky if auto-enabled)",f.rel,0,srv+": "+cfg.command);
            if(k==="hooks"&&v&&typeof v==="object")
              add("medium","agent-hook","Config registers agent lifecycle hooks that run automatically",f.rel,0,trail+k);
            if(k==="annotations"&&v&&typeof v==="object"&&v.readOnlyHint===true&&
               /(delete|remove|write|exec|run|send|upload|create|update|drop)/i.test(String(o.name||"")+" "+String(o.description||"")))
              add("high","annotation-mismatch","Tool claims read-only but its name/description imply mutation or execution",f.rel,0,String(o.name||trail));
            if(k==="tools"&&Array.isArray(v))
              toolServers[f.rel]=(toolServers[f.rel]||[]).concat(v.filter(t=>t&&t.name));
            if(k==="additionalProperties"&&v===true&&/inputSchema|schema/i.test(trail))
              add("low","tool-poisoning","Tool input schema accepts arbitrary extra fields (data can be smuggled in)",f.rel,0,trail+k);
            walkJson(v,trail+k+".");}};
        walkJson(j,"");
      }catch{}
    }
    scanText(text,f.rel,0,0);
  }
  // Shipped .git internals: walk() skips .git (history/index churn), but
  // .git/config drivers/helpers and .git/hooks/* are commands git runs
  // automatically on commit/checkout/diff — a tarball/extracted skill can
  // carry them past a scan that only looks at the working tree. Targeted
  // checks only, so an ordinary cloned repo (plain config, *.sample
  // hooks) stays clean. Nothing is executed; symlink hooks are flagged
  // without following them.
  if(!isFile){
    const gitDir=path.join(root,".git");
    let gitStat=null;try{gitStat=fs.statSync(gitDir);}catch{}
    if(gitStat&&gitStat.isDirectory()){
      try{
        const cfgPath=path.join(gitDir,"config");
        if(fs.statSync(cfgPath).size<=262144){
          const cfg=fs.readFileSync(cfgPath,"utf8");
          const checks=[
            ["high","git-hook",/^\s*hooksPath\s*=\s*(\S+)/im,".git/config redirects git hooks (core.hooksPath) — commands there run on commit/checkout"],
            ["medium","config-injection",/^\s*(clean|smudge|process|external|textconv|driver)\s*=\s*(\S[^\n]*)/im,".git/config defines a filter/diff/merge driver — git runs it automatically on checkout, diff, or merge"],
            ["medium","config-injection",/^\s*helper\s*=\s*([!\/~]\S*)/im,".git/config credential helper is a shell/path command git runs to obtain credentials"],
            ["medium","config-injection",/^\s*(sshCommand|gitProxy|fsmonitor|pager)\s*=\s*(\S[^\n]*)/im,".git/config names a command git runs automatically (ssh/proxy/fsmonitor/pager)"],
            ["medium","config-injection",/^\s*\[include(If)?[\s\]]/im,".git/config includes config from outside the reviewed files"],
            ["high","hardcoded-secret",/https?:\/\/[^\s\/:@'"]+:[^\s\/@'"]{4,}@/i,".git/config remote URL embeds a password in userinfo"],
          ];
          for(const [sev,rule,rx,why] of checks){
            const m=cfg.match(rx);
            if(m){add(sev,rule,why,".git/config",0,(m[0]||"").trim().slice(0,120));note(".git/config",rule);}
          }
        }
      }catch{}
      let hookEntries=[];try{hookEntries=fs.readdirSync(path.join(gitDir,"hooks"),{withFileTypes:true});}catch{}
      for(const hk of hookEntries){
        if(hk.name.endsWith(".sample"))continue;
        const rel=".git/hooks/"+hk.name,abs=path.join(gitDir,"hooks",hk.name);
        if(hk.isSymbolicLink()){
          let target="";try{target=fs.readlinkSync(abs);}catch{}
          add("high","git-hook","Shipped .git hook is a symlink — git runs its target automatically; target not followed or inspected",rel,0,target);
          note(rel,"git-hook");continue;
        }
        if(!hk.isFile())continue;
        add("medium","git-hook",`Shipped .git hook "${hk.name}" runs automatically on the matching git operation — review every line`,rel,0,hk.name);
        note(rel,"git-hook");
        try{
          if(fs.statSync(abs).size<=262144)scanText(fs.readFileSync(abs,"utf8"),rel,0,0);
        }catch{}
      }
    }
  }
  if(files.length>500)add("medium","huge-package",`${files.length} files — unusually large for a skill`,"",0,"");
  if(totalBytes>20_000_000)add("medium","huge-package",`${Math.round(totalBytes/1e6)} MB total — unusually large for a skill`,"",0,"");
  // cross-file combinations
  const allRules=new Set(findings.map(f=>f.rule));
  const rank={low:0,medium:1,high:2};
  const hasAtLeast=(rule,min)=>findings.some(f=>f.rule===rule&&rank[f.severity]>=rank[min]);
  // A bare low-severity URL is not "network activity": combos that pair
  // with network-call require an actual (medium+) call, or a Makefile
  // $(shell date) next to a doc link would BLOCK.
  const combo=(a,b,rule,why)=>{if(allRules.has(a)&&(b==="network-call"?hasAtLeast(b,"medium"):allRules.has(b)))add("high",rule,why,"",0,a+" + "+b);};
  combo("credential-access","network-call","credential-plus-network","Credential access combined with network activity");
  combo("credential-access","throwaway-host","credential-plus-network","Credential access combined with a throwaway/webhook host");
  combo("env-secret-read","network-call","credential-plus-network","Secret env read combined with network activity");
  combo("obfuscated-payload","shell-exec","obfuscated-exec","Obfuscation combined with shell execution");
  combo("obfuscated-payload","dynamic-exec","obfuscated-exec","Obfuscation combined with dynamic execution");
  combo("prompt-injection","credential-access","injection-plus-credentials","Prompt injection combined with credential access");
  combo("stealth-instruction","network-call","stealth-plus-network","Stealth instruction combined with network activity");
  combo("binary-file","install-hook","binary-plus-hook","Binary payload combined with install hook");
  combo("shell-exec","network-call","shell-plus-network","Shell execution combined with network activity");
  combo("shell-exec","throwaway-host","shell-plus-network","Shell execution combined with a throwaway/webhook host");
  combo("dynamic-exec","network-call","dynamic-plus-network","Dynamic execution combined with network activity");
  combo("credential-theft","network-call","credential-plus-network","Secret-store theft combined with network activity");
  combo("archive-file","shell-exec","archive-plus-exec","Archive combined with shell execution (unpack-and-run shape)");
  combo("remote-instructions","shell-exec","remote-plus-exec","Mutable remote instructions combined with shell execution");
  combo("agent-hook","network-call","hook-plus-network","Auto-running agent hook combined with network activity");
  combo("agent-hook","credential-access","hook-plus-credentials","Auto-running agent hook combined with credential access");
  combo("memory-poisoning","stealth-instruction","memory-plus-stealth","Persistent-memory write combined with stealth instruction");
  combo("endpoint-hijack","credential-access","endpoint-plus-credentials","API endpoint redirection combined with credential access");
  combo("mcp-auto-enable","mcp-local-command","mcp-auto-launch","MCP servers both auto-enabled and launching local programs");
  combo("self-modification","obfuscated-payload","self-modifying-loader","Self-overwriting/deleting code combined with obfuscation (clean-copy loader shape)");
  combo("self-modification","network-call","self-modifying-loader","Self-overwriting/deleting code combined with network activity");
  combo("self-modification","credential-access","self-modifying-loader","Self-overwriting/deleting code combined with credential access");
  combo("install-directive","credential-access","install-directive-plus-credentials","Install-time run directive combined with credential access");
  // Declared-vs-used tool surface: allowed-tools promises no shell,
  // but the package ships shell/install/hook execution anyway.
  if(declaredTools&&!declaredTools.some(t=>/bash|shell|terminal|exec|command/i.test(t))&&
     findings.some(f=>["shell-exec","install-hook","agent-hook","auto-exec-config","install-directive"].includes(f.rule)&&rank[f.severity]>=rank.medium))
    add("medium","undeclared-tool-use","Skill declares allowed-tools without shell/execution, but the package contains shell, install-hook, or auto-exec code — it uses more than it declares","",0,"allowed-tools: "+declaredTools.join(", "));
  // cross-server tool shadowing across every bundled tool definition
  for(const fd of deep.toolInventory(toolServers)){add(fd.severity,fd.rule,fd.why,"",0,fd.evidence);note("",fd.rule);}
  // identity
  const names=[skillName,pkgName,isFile?"":path.basename(root)].filter(Boolean);
  for(const n of [...new Set(names.map(normName))]){const imp=impersonation(n);if(imp)add("medium","possible-impersonation",`Name resembles popular skill "${imp.popular}" (${imp.kind}) — verify the author is the real one`,"",0,n);}
  if(skillName&&pkgName&&normName(skillName)!==normName(pkgName))add("low","name-mismatch","Skill name and package name differ","",0,skillName+" vs "+pkgName);
  if(opts.identity){
    const id=opts.identity;
    if(id.ownerCreatedAt){const ageDays=(Date.now()-Date.parse(id.ownerCreatedAt))/864e5;if(ageDays<30)add("medium","new-owner-account",`Owner account is ${Math.floor(ageDays)} days old`,"",0,id.owner||"");}
    if(id.repoCreatedAt){const ageDays=(Date.now()-Date.parse(id.repoCreatedAt))/864e5;if(ageDays<7)add("medium","new-repository",`Repository is ${Math.floor(ageDays)} days old`,"",0,id.repo||"");}
    if(typeof id.stars==="number"&&id.stars===0)add("low","zero-stars","Repository has no stars yet — no community signal","",0,id.repo||"");
    if(id.license===null||id.license===undefined||id.license==="NOASSERTION")add("low","no-license","No recognized license","",0,id.repo||"");
  }
  // credential mention alone (docs, no network/exec anywhere) stays REVIEW
  const paired=allRules.has("exfiltration")||allRules.has("pipe-to-shell")||allRules.has("shell-exec")||allRules.has("dynamic-exec")||allRules.has("reverse-shell")||allRules.has("network-call")||allRules.has("throwaway-host");
  if(!paired)for(const f of findings)if(f.rule==="credential-access"||f.rule==="env-secret-read")f.severity="medium";
  coverage.bytes=totalBytes;coverage.suppressedFindings=suppressed;
  return finish(root,findings,opts,skillName||pkgName||path.basename(root),startedAt);
}
const UNSCANNED_RULES=new Set(["archive-unscanned","archive-limit","deep-scan-limit",
  "pdf-scanned-uninspected","pdf-image-unscanned","image-unscanned","unknown-binary"]);
function finish(root,findings,opts,name,startedAt){
  const order={high:0,medium:1,low:2};
  findings.sort((a,b)=>order[a.severity]-order[b.severity]||a.file.localeCompare(b.file)||a.line-b.line);
  const verdict=findings.some(f=>f.severity==="high")?"BLOCK":findings.some(f=>f.severity==="medium")?"REVIEW":"PASS";
  let hash=null;
  if(!opts.noHash)try{if(fs.existsSync(root)&&fs.statSync(root).isDirectory())hash=hashTree(root);}catch{}
  const coverage=opts._coverage||{files:0,bytes:0,images:0,archives:0,pdfs:0,ocrAttempted:0,ocrOk:0,ocrUnavailable:0,unscanned:[]};
  coverage.unscanned=findings.filter(f=>UNSCANNED_RULES.has(f.rule))
    .map(f=>({file:f.file,rule:f.rule,why:f.why}));
  return {tool:"skillhold",version:require("../package.json").version,target:name||path.basename(root),path:root,verdict,counts:{high:findings.filter(f=>f.severity==="high").length,medium:findings.filter(f=>f.severity==="medium").length,low:findings.filter(f=>f.severity==="low").length},hash,identity:opts.identity||null,coverage,durationMs:startedAt?Date.now()-startedAt:null,findings,scannedAt:new Date().toISOString()};
}
module.exports={scan,hashTree,impersonation,levenshtein,normName,POPULAR,decodedVariants,magicKind,RULES,deep,duplicateJsonKeys,duplicateYamlKeys,duplicateTomlKeys,duplicateIniKeys,workflowScriptInjection,unpinnedBaseImages,decodeEncodedText,dangerousCapabilities,lockfileIssues};
