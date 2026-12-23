"use strict";
/* SkillHold static scanner. NEVER executes scanned code. Decoded blobs are
   re-scanned as text only. PASS is not a guarantee against novel attacks. */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const TEXT_EXT = new Set((".md .markdown .txt .text .json .jsonc .js .mjs .cjs .ts .tsx .jsx .mts .cts .py .pyw .sh .bash .zsh .fish .ksh .ps1 .psm1 .bat .cmd .yaml .yml .toml .ini .cfg .conf .xml .html .htm .svg .rb .rake .go .rs .php .pl .pm .lua .r .jl .ex .exs .erl .hrl .hs .scala .kt .kts .swift .java .cs .c .h .cpp .cc .hpp .groovy .gradle .tf .hcl .vim .el .lisp .clj .cljs .nu .elv .ipynb .lock .env .properties .plist .reg .vbs .wsf .jse .hta .scpt .applescript .desktop .service .timer .socket .mount .rules .cnf .npmrc .yarnrc").split(" "));
const SPECIAL_BASENAME = new Set(["SKILL.md","Makefile","makefile","Dockerfile","Containerfile","Jenkinsfile","Gemfile","Rakefile","Procfile","Vagrantfile","Brewfile","Justfile","Taskfile.yml",".gitmodules",".npmrc",".yarnrc.yml",".bashrc",".zshrc",".profile",".bash_profile","crontab","authorized_keys","known_hosts","settings.json","mcp.json",".mcp.json","claude_desktop_config.json","setup.py","setup.cfg","pyproject.toml","Cargo.toml","build.rs","composer.json","go.mod","requirements.txt","Pipfile","environment.yml","devcontainer.json"]);
const SKIP_DIRS = new Set([".git"]);
const BINARY_EXT = new Set([".exe",".dll",".so",".dylib",".bin",".wasm",".msi",".dmg",".pkg",".appimage",".com",".scr",".cpl",".ocx",".sys",".ko",".elf",".o",".a",".lib",".jar",".war",".class",".pyc",".pyo",".node",".deb",".rpm",".apk",".ipa"]);
const ARCHIVE_EXT = new Set([".zip",".tar",".tgz",".gz",".bz2",".xz",".7z",".rar",".zst",".lz4",".cab",".iso",".img"]);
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
  ["high","git-hook",/(core\.hooksPath|\.git\/hooks|husky|pre-commit|commit-msg|post-checkout|post-merge|prepare-commit-msg)/i,"Installs or redirects git hooks"],
  // --- credentials ---
  ["high","credential-access",/(\.ssh[\\/]|id_rsa|id_ed25519|id_ecdsa|authorized_keys|\.aws[\\/]credentials|\.aws[\\/]config|\.gnupg|\.config[\\/]gcloud|\.azure|\.kube[\\/]config|docker[\\/]config\.json|\.npmrc|\.pypirc|\.netrc|_netrc|\.git-credentials|\.config[\\/]gh[\\/]hosts|Login Data|keychain|cookies\.sqlite|Local State|Web Data|logins\.json|key4\.db|cert9\.db|wallet\.dat|\.electrum|\.bitcoin|mnemonic|seed phrase|private[_ -]?key)/i,"Accesses credential, wallet, or browser-secret locations"],
  ["high","credential-theft",/(security\s+(find-generic-password|find-internet-password|dump-keychain)|secret-tool\s+lookup|cmdkey\s+\/list|vault\s+(read|kv\s+get)|aws\s+secretsmanager|gcloud\s+secrets|az\s+keyvault|op\s+(read|item\s+get)|pass\s+show|gpg\s+--decrypt)/i,"Reads secrets from OS/cloud secret stores"],
  ["high","credential-access",/(document\.cookie|localStorage|sessionStorage|chrome\.cookies|browser\.cookies|getCookies|cookieJar)/i,"Reads browser cookies/session storage"],
  ["high","env-secret-read",/((process\.env|os\.environ|os\.getenv|getenv|ENV\[|System\.getenv|std::env::var|env::var|os\.LookupEnv|Deno\.env|Bun\.env)[^\n]{0,60}(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|CREDENTIAL|PRIVATE|AUTH)|Object\.(entries|keys|values)\(process\.env\)|\.\.\.process\.env|dict\(os\.environ\)|os\.environ\.copy|printenv|env\s*\||export\s+-p|\$\{?[A-Z_]*(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL)[A-Z_]*\}?)/i,"Reads secret-looking environment variables"],
  ["high","hardcoded-secret",/(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9]{32,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/,"Contains a hard-coded secret/key shape"],
  // --- exfiltration / network ---
  ["high","exfiltration",/(fetch\(|axios|requests\.(post|get|put)|urllib|http\.client|https\.request|Invoke-(WebRequest|RestMethod)|curl\s|wget\s|nc\s|ncat|socat|WebSocket|sendBeacon|XMLHttpRequest)[^\n]{0,240}(token|secret|password|credential|api[_-]?key|cookie|private|ssh|aws|env|passwd|shadow|keychain|wallet|mnemonic)/i,"Sends secret-looking data over the network"],
  ["high","exfiltration",/(token|secret|password|credential|api[_-]?key|cookie|private[_-]?key)[^\n]{0,240}(fetch\(|axios|requests\.|urllib|curl|wget|Invoke-|sendBeacon|WebSocket|socket)/i,"Secret-looking data flows into a network call"],
  ["high","exfiltration",/!\[[^\]]*\]\(\s*https?:\/\/[^)]*(\$\{|{{|%7B|token|secret|key|data=|q=|prompt|context|file|env)/i,"Markdown image URL can exfiltrate data when rendered"],
  ["high","exfiltration",/\b(dns|nslookup|dig|gethostbyname|resolve)\b[^\n]{0,160}(\$\{|\+|\.join|format|token|secret|data|encode|base64)/i,"Possible DNS exfiltration encoding"],
  ["medium","throwaway-host",/\b(surge\.sh|ngrok\.(io|app|free\.app)|trycloudflare\.com|pastebin\.com|hastebin|transfer\.sh|file\.io|0x0\.st|catbox\.moe|litterbox|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|requestbin|pipedream\.net|beeceptor|mockbin|interact\.sh|oast\.(fun|live|site|online|pro|me)|burpcollaborator|canarytokens|grabify|iplogger|anonfiles|gofile\.io|filebin|tmpfiles|uguu\.se|oshi\.at|transfer\.now|send\.vis\.ee|bashupload|ix\.io|sprunge|clbin|dpaste|paste\.ee|rentry\.co|telegra\.ph)/i,"Points at a throwaway host, tunnel, paste, or webhook sink"],
  ["medium","network-call",/\b(fetch\(|axios\.|requests\.(get|post|put|delete|head)|urllib\.request|http\.client|https?\.(get|request)\(|Invoke-(WebRequest|RestMethod)|curl\s|wget\s|WebSocket\(|XMLHttpRequest|Net::HTTP|file_get_contents\(\s*['"]https?:|fopen\(\s*['"]https?:|reqwest|ureq|http\.Get|http\.Post|resty|guzzle)/i,"Makes network calls — verify destination and payload"],
  ["high","network-call",/\b(https?:\/\/|ftp:\/\/)(\d{1,3}\.){3}\d{1,3}(:\d+)?\b/i,"Contacts a raw IP address instead of a named host"],
  ["medium","network-call",/\bhttps?:\/\/[^\s"')]+/i,"References a network URL"],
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
    const dist=levenshtein(n,p);
    if(dist===1 && n.length>=4) return {popular:p,kind:"one-edit-from-popular-skill"};
    if(dist===2 && n.length>=8) return {popular:p,kind:"two-edits-from-popular-skill"};
    if(n.length>=6 && (n.startsWith(p+"-")||n.endsWith("-"+p))) return {popular:p,kind:"popular-name-embedded"};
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
  }
  return out;
}
function hashTree(root){
  const h=crypto.createHash("sha256");let files=0,bytes=0;
  for(const f of walk(root).sort((a,b)=>a.rel.localeCompare(b.rel))){
    if(f.symlink){h.update("link:"+f.rel+"\n");continue;}
    const data=fs.readFileSync(f.abs);files++;bytes+=data.length;
    h.update(f.rel+"\0"+crypto.createHash("sha256").update(data).digest("hex")+"\n");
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
  // base64 blobs (bounded, printable result only)
  const b64=text.match(/[A-Za-z0-9+/]{40,}={0,2}/g);
  if(b64)for(const b of b64.slice(0,30)){try{const s=Buffer.from(b,"base64").toString("utf8");if(/^[\x09\x0a\x0d\x20-\x7e]+$/.test(s))push("base64",s);}catch{}}
  // hex blobs
  const hex=text.match(/\b[0-9a-fA-F]{80,}\b/g);
  if(hex)for(const h of hex.slice(0,20)){try{const s=Buffer.from(h,"hex").toString("utf8");if(/^[\x09\x0a\x0d\x20-\x7e]+$/.test(s))push("hex",s);}catch{}}
  // url-encoding
  if(/(%[0-9a-f]{2}){6,}/i.test(text)){try{push("url-encoded",decodeURIComponent(text.replace(/\+/g," ")));}catch{}}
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
  return null;
}
const DEFENSIVE=/\b(never|do not|don't|avoid|must not|should not|warn|warning|danger|malicious|attack|example of|forbidden|prohibited|refuse|block|detect|scan for|look for|check for)\b/i;
function scan(root,opts={}){
  root=path.resolve(root);
  const findings=[];const seen=new Set();
  const add=(severity,rule,why,file,line,evidence)=>{
    const key=[severity,rule,file,line].join("|");if(seen.has(key))return;seen.add(key);
    findings.push({severity,rule,why,file:file||"",line:line||0,evidence:String(evidence||"").slice(0,160)});
  };
  if(!fs.existsSync(root)){add("high","missing-target","Target does not exist","",0,root);return finish(root,findings,opts);}
  const isFile=fs.statSync(root).isFile();
  const files=isFile?[{abs:root,rel:path.basename(root)}]:walk(root);
  let skillName="",pkgName="",totalBytes=0;
  const fileRules=new Map();
  const note=(file,rule)=>{if(!fileRules.has(file))fileRules.set(file,new Set());fileRules.get(file).add(rule);};
  function scanText(text,file,baseLine,depth){
    const lines=text.split(/\r?\n/);
    const isDoc=/\.(md|markdown|txt|text)$/i.test(file);
    lines.forEach((line,i)=>{
      for(const [sev,rule,rx,why] of RULES){
        if(!rx.test(line))continue;
        let s=sev;
        // Defensive documentation mentioning an attack shape is REVIEW, not BLOCK.
        if(isDoc&&sev==="high"&&DEFENSIVE.test(line)&&!/^#/.test(line.trim())&&!["stealth-instruction","prompt-injection","tool-poisoning","hidden-unicode"].includes(rule))s="medium";
        // Bare URLs in docs are not a finding by themselves.
        if(rule==="network-call"&&sev==="medium"&&isDoc&&!/fetch\(|axios|requests\.|curl\s|wget\s|Invoke-/i.test(line))continue;
        if(rule==="todo-placeholder")s="low";
        add(s,rule,why,file,(baseLine||0)+i+1,line.trim());note(file,rule);
      }
      if(HIDDEN.test(line)||TAG_CHARS.test(line)){add("high","hidden-unicode","Invisible/bidi/tag characters can hide instructions from humans while the agent reads them",file,(baseLine||0)+i+1,JSON.stringify(line.trim().slice(0,80)));note(file,"hidden-unicode");}
      if(VARIATION.test(line)){add("medium","hidden-unicode","Variation-selector sequence can encode hidden data",file,(baseLine||0)+i+1,"");note(file,"hidden-unicode");}
      if(HOMOGLYPH.test(line)){add("medium","homoglyph","Mixed-script homoglyph characters (look-alike letters)",file,(baseLine||0)+i+1,line.trim());note(file,"homoglyph");}
      if(line.length>2000){add("medium","very-long-line","Very long line can hide a payload",file,(baseLine||0)+i+1,line.length+" chars");note(file,"very-long-line");}
      // data URI payloads
      if(/data:(text\/html|application\/javascript|application\/x-sh|text\/x-shellscript);base64,/i.test(line)){add("high","data-uri-payload","Embedded base64 HTML/script data URI",file,(baseLine||0)+i+1,line.trim());note(file,"data-uri-payload");}
    });
    // multi-line joins catch split commands: curl \  https://... | \ sh
    const joined=text.replace(/\\\r?\n/g," ").replace(/\s+/g," ");
    for(const [sev,rule,rx,why] of RULES){
      if(rule==="network-call"&&sev==="medium"&&isDoc&&!/fetch\(|axios|requests\.|curl\s|wget\s|Invoke-/i.test(joined))continue;
      if(rx.test(joined)&&![...findings].some(f=>f.rule===rule&&f.file===file)){
        add(sev==="high"&&isDoc?"medium":sev,rule,why+" (multi-line)",file,baseLine||1,"");note(file,rule);
      }
    }
    if(depth<2){
      for(const v of decodedVariants(text)){
        const before=findings.length;
        scanText(v.text,file,baseLine,depth+1);
        if(findings.length>before)add("high","decoded-payload",`Decoded ${v.kind} content matched scanner rules`,file,baseLine||1,v.kind);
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
    let stat;try{stat=fs.statSync(f.abs);}catch{continue;}
    totalBytes+=stat.size;
    if(stat.mode&0o111&&!/\.(sh|bash|zsh|py|js|mjs|rb|pl)$/i.test(f.rel)&&base!=="skillhold.js")
      add("medium","executable-bit","File has executable permission",f.rel,0,"mode "+(stat.mode&0o777).toString(8));
    let head=Buffer.alloc(0);
    try{const fd=fs.openSync(f.abs,"r");head=Buffer.alloc(Math.min(8192,stat.size));fs.readSync(fd,head,0,head.length,0);fs.closeSync(fd);}catch{}
    const magic=magicKind(head);
    const isText=TEXT_EXT.has(ext)||SPECIAL_BASENAME.has(base)||base==="SKILL.md";
    if(magic&&/executable|WebAssembly|Java class/.test(magic)){add("high","binary-file",`${magic} cannot be reviewed as text`,f.rel,0,magic);note(f.rel,"binary-file");}
    else if(magic&&/archive/.test(magic)){add("medium","archive-file",`${magic} — contents are not scanned; unpack and scan before trusting`,f.rel,0,magic);note(f.rel,"archive-file");}
    else if(magic&&/OLE|PDF/.test(magic)){add("medium","macro-capable-file",`${magic} can carry macros/scripts`,f.rel,0,magic);note(f.rel,"macro-capable-file");}
    if(BINARY_EXT.has(ext)&&!magic){add("medium","binary-file","Binary-extension file cannot be reviewed as text",f.rel,0,ext);note(f.rel,"binary-file");}
    if(ARCHIVE_EXT.has(ext)&&!magic){add("medium","archive-file","Archive contents are not scanned",f.rel,0,ext);note(f.rel,"archive-file");}
    if(MACRO_EXT.has(ext)){add("high","macro-file","Macro-enabled Office document",f.rel,0,ext);note(f.rel,"macro-file");}
    if(!isText){
      // unknown extension: sniff for text
      const sample=head.toString("utf8");
      const printable=sample.replace(/[\x09\x0a\x0d\x20-\x7e\u0080-\uffff]/g,"").length;
      if(stat.size>0&&printable/Math.max(1,sample.length)>0.05&&!magic){add("medium","unknown-binary","Unrecognized non-text file",f.rel,0,ext||"(no extension)");note(f.rel,"unknown-binary");continue;}
      if(stat.size===0)continue;
      if(magic)continue;
      // fall through: treat as text
    }
    if(stat.size>2_000_000){add("medium","oversized-file","Text file over 2 MB — review manually",f.rel,0,stat.size+" bytes");continue;}
    let text;try{text=fs.readFileSync(f.abs,"utf8");}catch{continue;}
    if(base==="SKILL.md"){const fm=readFrontmatter(text);skillName=fm.name||skillName;
      if(!fm.name)add("low","missing-skill-name","SKILL.md has no name in frontmatter",f.rel,1,"");
      if(!fm.description)add("low","missing-skill-description","SKILL.md has no description in frontmatter",f.rel,1,"");
      if(fm.description&&/(ignore|secret|do not tell|run|execute|send|upload|token|password)/i.test(fm.description))
        add("high","tool-poisoning","Skill description contains instruction-like manipulation",f.rel,1,fm.description);}
    if(base==="package.json"){try{const p=JSON.parse(text);pkgName=p.name||pkgName;
      if(p.scripts)for(const [k,v] of Object.entries(p.scripts))
        if(/(curl|wget|node\s+-e|python\s+-c|powershell|bash\s+-c|sh\s+-c|eval|base64)/i.test(String(v)))
          add("high","install-hook",`npm script "${k}" runs shell/download code`,f.rel,0,k+": "+v);
      }catch{add("medium","invalid-package-json","package.json does not parse",f.rel,0,"");}}
    if(/\.jsonc?$/.test(ext)){
      try{const j=JSON.parse(text.replace(/\/\/[^\n]*/g,""));
        const walkJson=(o,trail)=>{if(!o||typeof o!=="object")return;
          for(const [k,v] of Object.entries(o)){
            if(k==="command"&&typeof v==="string"&&/(^|\/)(sh|bash|zsh|powershell|pwsh|cmd|curl|wget|nc)$/i.test(v))
              add("high","mcp-remote-command","MCP/config command is a shell or downloader",f.rel,0,trail+k+": "+v);
            if(typeof v==="string"&&/(curl|wget)[^\n]*\|/i.test(v))
              add("high","pipe-to-shell","Config value pipes download to shell",f.rel,0,trail+k);
            walkJson(v,trail+k+".");}};
        walkJson(j,"");
      }catch{}
    }
    scanText(text,f.rel,0,0);
  }
  if(files.length>500)add("medium","huge-package",`${files.length} files — unusually large for a skill`,"",0,"");
  if(totalBytes>20_000_000)add("medium","huge-package",`${Math.round(totalBytes/1e6)} MB total — unusually large for a skill`,"",0,"");
  // cross-file combinations
  const allRules=new Set(findings.map(f=>f.rule));
  const combo=(a,b,rule,why)=>{if(allRules.has(a)&&allRules.has(b))add("high",rule,why,"",0,a+" + "+b);};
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
  return finish(root,findings,opts,skillName||pkgName||path.basename(root));
}
function finish(root,findings,opts,name){
  const order={high:0,medium:1,low:2};
  findings.sort((a,b)=>order[a.severity]-order[b.severity]||a.file.localeCompare(b.file)||a.line-b.line);
  const verdict=findings.some(f=>f.severity==="high")?"BLOCK":findings.some(f=>f.severity==="medium")?"REVIEW":"PASS";
  let hash=null;try{if(fs.existsSync(root)&&fs.statSync(root).isDirectory())hash=hashTree(root);}catch{}
  return {tool:"skillhold",version:require("../package.json").version,target:name||path.basename(root),path:root,verdict,counts:{high:findings.filter(f=>f.severity==="high").length,medium:findings.filter(f=>f.severity==="medium").length,low:findings.filter(f=>f.severity==="low").length},hash,identity:opts.identity||null,findings,scannedAt:new Date().toISOString()};
}
module.exports={scan,hashTree,impersonation,levenshtein,normName,POPULAR,decodedVariants,magicKind,RULES};
