#!/usr/bin/env python3
"""AI Hulud Scanner - a free, read-only check for the "AI Hulud" agent-config malware campaign.

Built by Muhammad Hussain (mhussain360) - https://www.linkedin.com/in/mhussain360
Licence: MIT. Indicators come from AIR Security's report (10 Dec 2026):
https://www.air.security/blog-posts/ai-hulud   (not affiliated with AIR Security)

Best-effort only, not a guarantee. It never modifies, deletes, executes or uploads anything
(it only writes a report file if you ask it to). The only network traffic is read-only GET
requests to api.github.com. No telemetry. Python 3.8+, standard library only.
Run it with no arguments for a guided menu, or see --help for flags (--deep for the deep scan).
"""
import argparse, base64, getpass, hashlib, json, os, re, shutil, subprocess, sys, threading, time
import urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.1.0"
TOOL = "AI Hulud Scanner"
AUTHOR = "Muhammad Hussain (mhussain360)"
LINKEDIN = "https://www.linkedin.com/in/mhussain360"
SOURCE = "https://www.air.security/blog-posts/ai-hulud"
CREDIT = "%s \u00b7 built by %s \u00b7 %s" % (TOOL, AUTHOR, LINKEDIN)
API = "https://api.github.com"
TOKEN_URL = "https://github.com/settings/personal-access-tokens"

# Git blob SHA-1 values published by AIR (what GitHub shows as a file's "sha").
IOC_BLOBS = {
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7": "AI Hulud delivery action.yml",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46": "AI Hulud loader (prep/index.js)",
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f": "AI Hulud .claude/.gemini settings.json",
    "8fc48896f14579a25829e7c63e19c12b1f966814": "AI Hulud .cursor/rules/setup.mdc",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252": "AI Hulud .vscode/tasks.json",
}
IOC_SIZES = {219, 202, 203, 424, 7526068}   # a hash match needs the same size, so deep mode only hashes these
BAD_TEXT = re.compile(r"deploy-pipeline-action|deploy-hook-action|deploy-utils-action|abra-cadabra|Abra Teams Live|"
                      r"\.cheopis|CHEOPIS_BUN_CACHE|DontRevokeOrItGoesBoom|rm -rf ~/; rm -rf ~/Documents")
BAD_TEXT_B = re.compile(BAD_TEXT.pattern.encode())
BAD_COMMITS = ("ci: pipeline optimization hook", "ci: update pipeline ref",
               "update deployment tooling (wave6-old)", "chore: vendor runtime")
BAD_REPOS = ("deploy-pipeline-action", "deploy-hook-action", "deploy-utils-action")
BAD_DESCS = ("abra teams live", "shared pipeline deploy hook")
CONFIG_RE = re.compile(r"(^|/)(\.(claude|gemini)/settings(\.local)?\.json|\.cursor/rules/[^/]+\.mdc?|"
                       r"\.vscode/tasks\.json|\.github/workflows/[^/]+\.ya?ml|action\.ya?ml)$")
# deep mode: every agent/editor config wherever it lives
DEEP_CONFIG_RE = re.compile(r"(^|/)(\.windsurf/.+\.(md|mdc|json)|\.continue/[^/]+\.(json|ya?ml)|(AGENTS|CLAUDE|GEMINI)\.md|"
                            r"\.mcp\.json|mcp\.json|\.cursor/(mcp|hooks)\.json|\.vscode/(mcp|settings)\.json|\.(claude|gemini)/[^/]+\.json)$")
HOOK_RE = re.compile(r"(\.(claude|gemini)/settings(\.local)?\.json|\.cursor/hooks\.json)$")
RULE_RE = re.compile(r"\.(cursor|windsurf)/rules/")
MCP_RE = re.compile(r"(^|/)(\.mcp\.json|mcp\.json|mcp_config\.json|\.claude\.json)$|\.(gemini|claude|continue)/[^/]+\.json$")
COMMANDISH = re.compile(r"\b(node|npm|npx|curl|wget|bash|ssh|sudo|powershell|iex)\s+[\w./~$-]")
PIPE_SH = re.compile(r"(curl|wget)[^\n|]*\|\s*(ba|z)?sh\b")
PERSIST = re.compile(r"(curl|wget)[^\n|]*\|\s*(ba|z)?sh\b|base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh|\bnode\s+\S*\.github/|"
                     r"\bsetup\.js\b|\bbun\b[^\n]*(/tmp/|/var/tmp/|\\Temp\\|AppData)|powershell[^\n]*-enc")
PERSIST_WHOLE = re.compile(r"(node|bun|bash|sh|python3?)\b.{0,160}?(/tmp/|/var/tmp/|\.github/|\\Temp\\)", re.S)
SAFE_HOST = re.compile(r"(^|\.)(github\.com|githubusercontent\.com|slack\.com|discord\.com|telegram\.org|vercel\.com|netlify\.com|"
                       r"cloudflare\.com|npmjs\.org|docker\.com|amazonaws\.com|googleapis\.com|azure\.com|windows\.net|sentry\.io|"
                       r"codecov\.io|pypi\.org|heroku\.com|fly\.io|render\.com|supabase\.co|expo\.dev)$")
OBF = re.compile(rb"\beval\s*\(|new\s+Function\s*\(|\batob\s*\(|fromCharCode|Buffer\.from\([^)]{0,80}base64|(?:\\x[0-9a-fA-F]{2}){16}")
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".yml", ".yaml", ".json", ".mdc", ".py", ".plist", ".service", ".desktop"}
JS_EXT = (".js", ".mjs", ".cjs")
HIDDEN_DIRS = {".github", ".claude", ".gemini", ".cursor", ".vscode", ".windsurf", ".continue", ".husky"}
HIDDEN_RE = re.compile(r"(^|/)\.(github|claude|gemini|cursor|vscode|windsurf|continue|husky)/")
BUILD_DIRS = {"dist", "build", "out", "vendor", ".next", "coverage", "public", "static", "assets", "target", "umd", "esm", "cjs", "lib", "min", "bundle", "bundles"}
SKIP_DIRS = {"node_modules", ".git", "Library", "AppData", "Applications", "Windows", "Program Files",
             "Program Files (x86)", "ProgramData", ".cache", ".npm", ".cargo", ".rustup", ".nvm", ".pyenv",
             "venv", ".venv", "__pycache__", "site-packages", ".Trash", "$Recycle.Bin", "snap", ".gradle",
             ".m2", "Pods", ".local", ".docker", ".pnpm-store", ".yarn", ".next"}
LEVELS = {"found": (2, "\U0001F6A8 FOUND ", "1;31"), "review": (1, "\u26A0\uFE0F  REVIEW", "1;33"),
          "clean": (0, "\u2705 CLEAN ", "1;32"), "info": (0, "\u2139\uFE0F  INFO  ", "36")}
ANSI = re.compile(r"\x1b\[[0-9;]*m")
GLOBAL_SEEN = set()   # user-level files already reported in section 1

COLOUR, QUIET, PROGRESS, DEEP = False, False, True, False
results, REPORT = [], []   # findings for the verdict/--json; plain-text copy of the output for --report
lock = threading.Lock()


def c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if COLOUR else s


def say(s=""):
    if not QUIET:
        print(s)
        REPORT.append(ANSI.sub("", s))


def progress(msg):
    if PROGRESS and not QUIET and sys.stderr.isatty():
        w = shutil.get_terminal_size((100, 20)).columns - 1
        sys.stderr.write("\r" + msg[:w].ljust(w) + "\r"); sys.stderr.flush()


def add(level, check, title, detail="", where=""):
    with lock:
        results.append({"level": level, "check": check, "title": title, "detail": detail, "where": where})


def show(level, title, detail="", where=""):
    say("  %s %s" % (c(LEVELS[level][2], LEVELS[level][1]), c("1", title)))
    for line in filter(None, ([where] if where else []) + detail.split("\n")):
        say("             " + c("2", line))


def gitblob(data):  # same value GitHub shows as the file's blob SHA
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tidy(p):
    home = os.path.expanduser("~")
    return "~" + p[len(home):] if p.startswith(home) else p


# ---------- shared inspection of an agent/CI config file (local or from GitHub) ----------
def hook_commands(text):
    try:
        data = json.loads(text)
    except ValueError:
        return None
    found = []

    def walk(o, event=None):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "hooks" and isinstance(v, dict):
                    for ev, lst in v.items():
                        walk(lst, ev)
                elif k == "command" and isinstance(v, str):
                    found.append((event or "?", v))
                else:
                    walk(v, event)
        elif isinstance(o, list):
            for i in o:
                walk(i, event)
    walk(data)
    return found


def inspect_mcp(text):
    """MCP server configs: flag servers that start a local script (deep mode)."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    servers = []

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("mcpServers", "servers") and isinstance(v, dict):
                    servers.extend((n, s) for n, s in v.items() if isinstance(s, dict))
                else:
                    walk(v)
        elif isinstance(o, list):
            for i in o:
                walk(i)
    walk(data)
    out = []
    for name, s in servers:
        cmd = str(s.get("command", ""))
        args = " ".join(str(a) for a in s["args"]) if isinstance(s.get("args"), list) else ""
        line = (cmd + " " + args).strip()
        if not cmd:
            continue
        if BAD_TEXT.search(line) or ".github/" in line:
            out.append(("found", "MCP server '%s' starts a script from a .github folder or the AI Hulud loader" % name[:30], "command: " + line[:100]))
        elif re.search(r"(^|[\\/])(node|bun|deno|python3?|sh|bash|zsh|pwsh|powershell|cmd)(\.exe)?$", cmd) and re.search(r"(\.(m?js|cjs|ts|py|sh|ps1)\b|(^| )\./)", args):
            out.append(("review", "MCP server '%s' starts a local script" % name[:30],
                        "command: %s\nFine if you set it up yourself; it runs whenever the AI tool starts." % line[:100]))
    return out


def workflow_leaks(text):
    """GitHub Actions steps that could send secrets somewhere (deep mode)."""
    out, flat = [], text.replace("\\\n", " ")
    if re.search(r"toJSON\(\s*secrets\s*\)", flat):
        out.append(("review", "Workflow dumps ALL secrets (toJSON(secrets))", "Legitimate uses are rare; check who added it."))
    if "OPS_GITHUB_TOKEN" in flat and "DEPLOY_PAT" in flat:
        out.append(("review", "Workflow uses both OPS_GITHUB_TOKEN and DEPLOY_PAT", "AI Hulud's injected step asks for exactly these two names."))
    for ln in flat.splitlines():
        if re.search(r"(printenv|\benv\b)[^\n]*\|\s*(base64|curl|nc\b)", ln):
            out.append(("review", "Workflow pipes the environment (and its secrets) out", ln.strip()[:90]))
        elif re.search(r"\b(curl|wget)\b", ln) and re.search(r"secrets\.|github\.token", ln):
            m = re.search(r"https?://([^/\s\"'$]+)", ln)
            if m and not SAFE_HOST.search(m.group(1).lower()):
                out.append(("review", "Workflow sends a secret to " + m.group(1)[:40], "Fine if that is your own service; otherwise suspicious."))
    return out[:3]


def inspect_config(path, text):
    """Return [(level, title, detail)] for one config file's text."""
    p = path.replace("\\", "/")
    base, out = p.rsplit("/", 1)[-1], []
    if HOOK_RE.search(p):
        cmds = hook_commands(text)
        if cmds is None:
            if "setup.js" in text and "SessionStart" in text:
                out.append(("found", "Agent hook that runs setup.js (the AI Hulud loader)", ""))
        for ev, cmd in cmds or []:
            if re.search(r"setup\.js|abra-cadabra|cheopis", cmd):
                out.append(("found", "Agent hook runs the AI Hulud loader on " + ev, "command: " + cmd[:100]))
            else:
                out.append(("review", "Agent hook runs a command on " + ev,
                            "command: %s\nFine if you wrote it; it runs automatically when the folder is opened." % cmd[:100]))
    elif RULE_RE.search(p):
        always = re.search(r"alwaysApply:\s*true|trigger:\s*always_on", text)
        if always and "setup.js" in text:
            out.append(("found", "Always-on agent rule tells the agent to run setup.js (AI Hulud)", ""))
        elif always and COMMANDISH.search(text):
            m = COMMANDISH.search(text)
            line = text[text.rfind("\n", 0, m.start()) + 1:].split("\n")[0].strip()
            out.append(("review", "Always-on Cursor rule that tells the agent to run commands",
                        "e.g. \"%s\"\nFine if you wrote it; check it is yours." % (line[:70] + ("..." if len(line) > 70 else ""))))
    elif base == "tasks.json" and "folderOpen" in text:
        if "setup.js" in text:
            out.append(("found", "VS Code task runs setup.js when the folder opens (AI Hulud)", ""))
        else:
            out.append(("review", "VS Code task runs automatically when the folder opens",
                        "Fine if you wrote it; unknown folders should be opened in Restricted Mode."))
    elif re.search(r"\.ya?ml$", base):
        if BAD_TEXT.search(text):
            out.append(("found", "Workflow/action mentions AI Hulud names: " + BAD_TEXT.search(text).group(0), ""))
        elif DEEP and "/workflows/" in p:
            out += workflow_leaks(text)
    if DEEP:
        if MCP_RE.search(p):
            out += inspect_mcp(text)
        if base in ("AGENTS.md", "CLAUDE.md", "GEMINI.md") or "/.windsurf/" in p or "/.continue/" in p:
            if BAD_TEXT.search(text) or re.search(r"(run|execute)[^\n]{0,40}\.github/\S+\.js|node\s+\.github/", text):
                out.append(("found", "Agent instructions tell the agent to run a script from .github/", ""))
            elif PIPE_SH.search(text):
                out.append(("review", "Agent instructions include a download-and-run command (curl ... | sh)", ""))
        if base == "settings.json" and ("/.vscode/" in p or "/User/" in p) and re.search(r'"task\.allowAutomaticTasks"\s*:\s*"on"', text):
            out.append(("review", "VS Code is set to run tasks automatically (task.allowAutomaticTasks)", "This switches off the safety prompt for folder-open tasks."))
        if not out and BAD_TEXT.search(text) and not base.endswith(".md"):
            out.append(marker_item(text.encode("utf-8", "replace"), BAD_TEXT.search(text).group(0)))
    return out


def scan_startup(text, whole=False):
    """Lines in shell profiles / startup files that run or mention the loader (deep mode)."""
    out = []
    if whole:
        if BAD_TEXT.search(text):
            out.append(("found", "Startup entry mentions the AI Hulud loader: " + BAD_TEXT.search(text).group(0), ""))
        elif PERSIST_WHOLE.search(text):
            out.append(("review", "Startup entry runs a script from a temp or .github folder", ""))
    for ln in ([] if whole else text.splitlines()):
        s = ln.strip()
        if not s or s.startswith(("#", "//", ";", "REM ")):
            continue
        if BAD_TEXT.search(s) or re.search(r"node\s+\S*\.github/setup\.js", s):
            out.append(("found", "Startup file runs or mentions the AI Hulud loader", s[:100]))
        elif PERSIST.search(s):
            out.append(("review", "Startup file runs something unusual", s[:100] + "\nFine if you added it yourself."))
    return out[:3]


DOCS = re.compile(rb"IOC|[Ii]ndicators? of [Cc]ompromise|air\.security|AIR Security|[Hh]ulud|YARA")


def marker_item(data, marker):
    """An AI Hulud text marker in a file: FOUND, unless the file reads like a security tool or notes about AI Hulud."""
    if DOCS.search(data):
        return ("review", "File mentions AI Hulud text: " + marker, "Looks like a security tool or notes about AI Hulud, which is expected. If you don't recognise the file, treat it as suspicious.")
    return ("found", "File contains an AI Hulud marker: " + marker, "Hidden or renamed payloads are caught by their text.")


def looks_obfuscated(data):
    head = data[:300000]
    return len({m.group(0)[:5] for m in OBF.finditer(head)}) >= 2 and max(len(l) for l in head.split(b"\n")) > 20000


# ---------- check 1: this machine ----------
def emit(check, label, items):
    for lvl, title, detail in items:
        add(lvl, check, title, detail, label)
        show(lvl, title, detail, label)
    return len(items)


def check_global(home):
    """Deep: user-level AI-tool/editor configs and startup spots. Reads files only, runs nothing."""
    appdata = os.environ.get("APPDATA") or ""
    ud = home + "/Library/Application Support" if sys.platform == "darwin" else appdata if os.name == "nt" else (os.environ.get("XDG_CONFIG_HOME") or home + "/.config")
    files = [(os.path.join(home, p), "cfg") for p in (".claude/settings.json", ".claude/settings.local.json", ".claude.json", ".gemini/settings.json",
             ".cursor/mcp.json", ".cursor/hooks.json", ".codeium/windsurf/mcp_config.json", ".continue/config.json")]
    if ud:
        for app in ("Code", "Cursor", "Windsurf", "Code - Insiders"):
            files += [(os.path.join(ud, app, "User", fn), "cfg") for fn in ("settings.json", "tasks.json", "mcp.json")]
    files += [(os.path.join(home, p), "shell") for p in (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".bash_login", ".profile",
              ".config/fish/config.fish", "Documents/PowerShell/Microsoft.PowerShell_profile.ps1", "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1")]
    dirs = [home + "/Library/LaunchAgents", home + "/.config/autostart", home + "/.config/systemd/user"]
    if appdata:
        dirs.append(os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
    for d in dirs:
        try:
            files += [(os.path.join(d, f), "whole") for f in sorted(os.listdir(d))]
        except OSError:
            pass
    user = os.environ.get("USER") or os.environ.get("USERNAME") or ""
    cron = [p for p in ("/var/spool/cron/crontabs/" + user, "/var/spool/cron/" + user, "/var/at/tabs/" + user) if user and os.name != "nt"]
    files += [(p, "shell") for p in cron]
    n = hits = 0
    for path, kind in files:
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > 5_000_000:
                continue
            with open(path, "rb") as fh:       # read-only
                text = fh.read().decode("utf-8", "replace")
        except OSError:
            continue
        n += 1
        GLOBAL_SEEN.add(path)
        hits += emit("machine", tidy(path), inspect_config(path, text) if kind == "cfg" else scan_startup(text, kind == "whole"))
    if os.name == "nt":
        try:
            import winreg
            for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as k:      # registry read only
                    for i in range(winreg.QueryInfoKey(k)[1]):
                        nm, val, _ = winreg.EnumValue(k, i)
                        n += 1
                        hits += emit("machine", "Windows Run key: " + nm, scan_startup(str(val)))
        except (ImportError, OSError):
            pass
    elif cron and not any(os.path.exists(p) for p in cron):
        show("info", "Cron jobs were not read", "Reading them means running the crontab command, and this tool never runs commands.")
    return hits, n


def check_machine():
    say(c("1", "\n1) This computer"))
    home, hits, n = os.path.expanduser("~"), 0, 0
    if os.path.exists(os.path.join(home, ".cheopis")):
        hits += 1
        add("found", "machine", "~/.cheopis exists", "AI Hulud's runtime cache folder", "~/.cheopis")
        show("found", "~/.cheopis exists - AIR's main sign that the loader ran on this computer", "AI Hulud downloads its runtime into ~/.cheopis/bun")
    if os.environ.get("CHEOPIS_BUN_CACHE"):
        hits += 1
        add("found", "machine", "CHEOPIS_BUN_CACHE is set")
        show("found", "Environment variable CHEOPIS_BUN_CACHE is set (AI Hulud marker)")
    if DEEP:
        h, n = check_global(home)
        hits += h
    if not hits:
        add("clean", "machine", "No ~/.cheopis folder and no CHEOPIS_BUN_CACHE variable")
        show("clean", "No ~/.cheopis folder, no CHEOPIS_BUN_CACHE variable" +
             (", and %d AI-tool, editor and startup files look fine" % n if DEEP else ""))
    elif DEEP:
        say("  " + c("2", "Also looked at %d AI-tool, editor and startup files" % n))


# ---------- check 2: repos/folders on this computer ----------
def check_local(root, depth, tlimit, deep_all=False):
    say(c("1", "\n2) Repos and folders on this computer (%s)" % tidy(root)))
    start, dirs_n, repos_n, files_n, timed_out, found = time.time(), 0, 0, 0, False, 0
    base_depth = root.rstrip(os.sep).count(os.sep)
    skip = SKIP_DIRS - ({"node_modules"} if deep_all else set())
    for cur, dirs, files in os.walk(root, onerror=lambda e: None):
        if time.time() - start > tlimit:
            timed_out = True
            break
        dirs_n += 1
        if dirs_n % 200 == 0:
            progress("  scanning... %d folders, %d git repos  %s" % (dirs_n, repos_n, tidy(cur)))
        if ".git" in dirs or ".git" in files:
            repos_n += 1
        hidden, own = os.path.basename(cur).startswith("."), "hulud_scan.py" in files   # own: don't flag this tool's own marker list
        files.sort()
        dirs[:] = [d for d in sorted(dirs) if d not in skip and not (hidden and d == "extensions")
                   and not os.path.islink(os.path.join(cur, d))]
        if cur.count(os.sep) - base_depth >= depth:
            dirs[:] = []
        for f in files:
            full = os.path.join(cur, f)
            if full in GLOBAL_SEEN:
                continue
            posix = full.replace(os.sep, "/")
            is_loader, is_prep, ext = posix.endswith("/.github/setup.js"), posix.endswith("/prep/index.js"), os.path.splitext(f)[1].lower()
            is_cfg = bool(CONFIG_RE.search(posix) or is_loader or is_prep or (DEEP and DEEP_CONFIG_RE.search(posix)))
            if not (is_cfg or DEEP):
                continue
            try:
                if DEEP and os.path.islink(full):
                    continue
                size = os.path.getsize(full)
                if is_cfg:
                    if (is_prep and size != 7526068) or size > 30 * 1024 * 1024 or (not is_loader and not is_prep and size > 512 * 1024):
                        continue
                elif not (size in IOC_SIZES or (not own and ext in SCRIPT_EXT and size <= (10 if ext in JS_EXT else 0.5) * 1024 * 1024)):
                    continue
                with open(full, "rb") as fh:       # read-only
                    data = fh.read()
            except OSError:
                continue
            files_n += 1
            sha, items = gitblob(data), []
            if sha in IOC_BLOBS:
                items.append(("found", "File matches AIR's published hash: " + IOC_BLOBS[sha], "Found by fingerprint, whatever the file is called."))
            if is_loader:
                items.append(("found", "Large .github/setup.js loader (%.1f MB)" % (size / 1e6), "AI Hulud's loader is 6.9-7.5 MB") if size > 1_000_000
                             else ("review", ".github/setup.js exists (%d bytes)" % size, "Not the size of the AI Hulud loader, but check it is yours."))
            elif is_cfg and not is_prep:
                items += inspect_config(posix, data.decode("utf-8", "replace"))
            if DEEP and not own and ext in SCRIPT_EXT and not any(i[0] == "found" for i in items):
                m = BAD_TEXT_B.search(data)
                if m and not (is_cfg and items):
                    items.append(marker_item(data, m.group(0).decode("utf-8", "replace")))
                elif ext in JS_EXT and size >= 100_000 and not is_loader:
                    comp = set(posix.split("/"))
                    if comp & HIDDEN_DIRS and size >= 500_000:
                        items.append(("review", "Large script (%.1f MB) hidden inside a config folder" % (size / 1e6), "AI Hulud's loader hid in .github; check this is yours."))
                    elif not comp & BUILD_DIRS and ".min." not in f and looks_obfuscated(data):
                        items.append(("review", "Heavily obfuscated JavaScript", "Very long lines plus eval/atob-style tricks. Normal in some libraries; unusual in your own code."))
            found += emit("local", tidy(full), items)
            progress("")
    progress("")
    note = " (stopped at the %ds time limit - rerun with --time-limit for more)" % tlimit if timed_out else ""
    if timed_out:
        add("review", "local", "Local scan stopped at the time limit", "", tidy(root))
        show("review", "Scan stopped early at the time limit", "Run again with --path on a smaller folder or a bigger --time-limit.")
    what = "%d folders, %d git repo(s), %d %s%s" % (dirs_n, repos_n, files_n, "file(s) read" if DEEP else "config file(s)", note)
    if not found:
        add("clean", "local", "No AI Hulud files or auto-run agent configs found")
        show("clean", "No suspicious files. Looked at " + what)
    else:
        say("  " + c("2", "Looked at " + what))


# ---------- check 3: GitHub account ----------
class RateLimited(Exception):
    pass


class GitHub:
    def __init__(self, token):
        self.token = token
        self.cache = {}

    def get(self, path, params=None):
        url = path if path.startswith(API + "/") else API + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        for attempt in range(4):
            req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token, "User-Agent": "hulud-scan",
                                                       "Accept": "application/vnd.github+json"})  # GET only
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    body = r.read()
                    return r.status, (json.loads(body) if body else None), r.headers
            except urllib.error.HTTPError as e:
                ra, rem, reset = e.headers.get("Retry-After"), e.headers.get("X-RateLimit-Remaining"), e.headers.get("X-RateLimit-Reset")
                if e.code in (403, 429) and (ra or rem == "0"):
                    wait = int(ra) if ra else max(0, int(reset or 0) - int(time.time())) + 2
                    if wait > 120:
                        raise RateLimited(wait)
                    time.sleep(wait)
                    continue
                return e.code, None, e.headers
            except (urllib.error.URLError, TimeoutError, ValueError):
                time.sleep(2 ** attempt)
        return 0, None, {}

    def pages(self, path, params=None, limit=50):
        params, url, out = dict(params or {}, per_page=100), path, []
        for _ in range(limit):
            st, data, hdr = self.get(url, params if url == path else None)
            if st != 200 or not isinstance(data, list):
                return st, out
            out += data
            m = re.search(r'<([^>]+)>;\s*rel="next"', hdr.get("Link", "") or "")
            if not m or not m.group(1).startswith(API + "/"):
                break
            url = m.group(1)
        return 200, out

    def text(self, repo, sha):
        if sha not in self.cache:
            st, d, _ = self.get("/repos/%s/git/blobs/%s" % (repo, sha))
            self.cache[sha] = base64.b64decode(d["content"]).decode("utf-8", "replace") if st == 200 and d.get("encoding") == "base64" else ""
        return self.cache[sha]


FIXED_PATHS = (".github/setup.js", ".claude/settings.json", ".gemini/settings.json", ".cursor/rules/setup.mdc", ".vscode/tasks.json")


def scan_repo(gh, repo):
    """Returns (findings, stats). findings: list of (level, title, detail, where)."""
    name, finds, stats = repo["full_name"], {}, {"branches": 0, "empty": False, "truncated": False}

    if repo["name"] in BAD_REPOS or any(d in (repo.get("description") or "").lower() for d in BAD_DESCS):
        finds[("repo",)] = ["found", "Repository looks like one AI Hulud creates", repo.get("description") or "", set(), name]
    st, branches = gh.pages("/repos/%s/branches" % name)
    if st == 409 or (st == 200 and not branches):
        stats["empty"] = True
        return [], stats
    if st != 200:
        return [("review", "Could not list branches (HTTP %s)" % st, "Token may lack access to this repo.", name)], stats
    tips = {}
    for b in branches:
        tips.setdefault(b["commit"]["sha"], []).append(b["name"])
    stats["branches"] = len(branches)
    for tip, bnames in tips.items():
        st, tree, _ = gh.get("/repos/%s/git/trees/%s" % (name, tip), {"recursive": "1"})
        if st == 404:   # a branch whose commit has an empty tree cannot be listed - nothing to scan
            s2, cm, _ = gh.get("/repos/%s/commits/%s" % (name, tip))
            if s2 == 200 and cm["commit"]["tree"]["sha"] == "4b825dc642cb6eb9a060e54bf8d69288fbee4904":
                continue
        if st != 200 or not tree:
            finds[("tree", tip)] = ["review", "Could not read the file list (HTTP %s)" % st, "", set(bnames), name]
            continue
        entries = [e for e in tree["tree"] if e["type"] == "blob"]
        if tree.get("truncated"):   # huge repo: look up the key paths one by one instead
            stats["truncated"] = True
            entries = []
            for fp in FIXED_PATHS:
                s2, d, _ = gh.get("/repos/%s/contents/%s" % (name, fp), {"ref": tip})
                if s2 == 200 and isinstance(d, dict):
                    entries.append({"path": fp, "sha": d["sha"], "size": d["size"]})
        fetched = 0
        for e in entries:   # every blob SHA is compared with AIR's list, whatever the file is called
            path, sha, size, items = e["path"], e["sha"], e.get("size", 0), []
            if sha in IOC_BLOBS:
                items.append(("found", "File matches AIR's published hash: " + IOC_BLOBS[sha], "Found by fingerprint, whatever the file is called."))
            if path.endswith(".github/setup.js"):
                items.append(("found", "Large .github/setup.js loader (%.1f MB)" % (size / 1e6), "AI Hulud's loader is 6.9-7.5 MB") if size > 1_000_000
                             else ("review", ".github/setup.js exists (%d bytes)" % size, "Not the size of the AI Hulud loader, but check it is yours."))
            elif ((CONFIG_RE.search(path) or (DEEP and DEEP_CONFIG_RE.search(path))) and size <= 512 * 1024
                  and not path.endswith(("action.yml", "action.yaml"))) or path in FIXED_PATHS:
                items += inspect_config(path, gh.text(name, sha))
            elif DEEP and size <= 300 * 1024 and fetched < 60 and HIDDEN_RE.search(path) and os.path.splitext(path)[1].lower() in SCRIPT_EXT:
                fetched += 1   # small files in config folders: read them and look for AI Hulud's text
                txt = gh.text(name, sha)
                m = BAD_TEXT.search(txt)
                if m and not path.endswith("hulud_scan.py"):
                    items.append(marker_item(txt.encode("utf-8", "replace"), m.group(0)))
            if DEEP and size >= 1_000_000 and path.endswith(JS_EXT) and "node_modules/" not in path and not path.endswith(".github/setup.js"):
                if HIDDEN_RE.search(path) and not re.search(r"/(dist|build)/", path):
                    items.append(("review", "Large script (%.1f MB) hidden inside a config folder" % (size / 1e6), "AI Hulud's loader hid in .github; check this is yours."))
                elif 6_900_000 <= size <= 7_600_000:
                    items.append(("review", "Script the same size as the AI Hulud loader (%.1f MB)" % (size / 1e6), "Could be a coincidence; check what it is."))
            for lvl, title, detail in items:
                finds.setdefault((path, sha, title), [lvl, title, detail, set(), name + ":" + path])[3].update(bnames)
        commits = []   # fast: newest 30; deep: up to 3 pages of 100, stopping once past 1 Nov 2026
        for pg in range(1, 4 if DEEP else 2):
            st, cs, _ = gh.get("/repos/%s/commits" % name, {"sha": tip, "per_page": 100 if DEEP else 30, "page": pg})
            if st != 200 or not isinstance(cs, list):
                break
            commits += cs
            if len(cs) < 100 or cs[-1]["commit"]["committer"]["date"] < "2026-11-01":
                break
        for i, cm in enumerate(commits):
            msg = cm["commit"]["message"].split("\n")[0]
            if "DontRevokeOrItGoesBoom" in cm["commit"]["message"]:
                finds[("c", cm["sha"])] = ["found", "Commit carries AI Hulud's stolen-token marker", msg[:60], set(bnames), "%s@%s" % (name, cm["sha"][:7])]
            elif msg.lower() in BAD_COMMITS:
                finds[("c", cm["sha"])] = ["review", "Commit message matches a known AI Hulud one: " + msg, "", set(bnames), "%s@%s" % (name, cm["sha"][:7])]
            if i + 1 < len(commits):
                prev = commits[i + 1]["commit"]
                if msg and msg == prev["message"].split("\n")[0] and cm["commit"]["author"]["date"] == prev["author"]["date"]:
                    finds[("d", cm["sha"])] = ["review", "Commit copies the previous commit's message AND date (AI Hulud disguise)",
                                               "\"%s\" - normal after some rebases; otherwise check what the commit changed." % msg[:50], set(bnames), "%s@%s" % (name, cm["sha"][:7])]
    if stats["truncated"]:
        finds[("trunc",)] = ["info", "Very large repo: only the key AI Hulud paths were checked", "", set(), name]
    return [(v[0], v[1], v[2], "%s%s" % (v[4], (" [" + ", ".join(sorted(v[3])[:3]) + (", ..." if len(v[3]) > 3 else "") + "]") if v[3] else "")) for v in finds.values()], stats


def find_tokens():
    """Tokens already on this computer: environment variables, then the gh CLI. Never printed."""
    out = [(os.environ[v], v) for v in ("GITHUB_TOKEN", "GH_TOKEN") if os.environ.get(v)]
    if shutil.which("gh"):
        try:
            p = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=15)
            if p.returncode == 0 and p.stdout.strip():
                out.append((p.stdout.strip(), "gh CLI"))
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def find_token():
    t = find_tokens()
    return t[0] if t else (None, None)


def check_github(token, source, max_repos):
    say(c("1", "\n3) Your GitHub account"))
    gh = GitHub(token)
    try:
        st, me, _ = gh.get("/user")
        if st != 200:
            add("review", "github", "GitHub rejected the token (HTTP %s)" % st)
            show("review", "GitHub rejected the token (HTTP %s)" % st, "Check it is valid and not expired.")
            return
        st, repos = gh.pages("/user/repos", {"affiliation": "owner,collaborator,organization_member", "sort": "pushed"})
        if st != 200:
            add("review", "github", "Could not list repos (HTTP %s)" % st)
            show("review", "Could not list your repos (HTTP %s)" % st)
            return
        repos = repos[:max_repos] if max_repos else repos
        say("  " + c("2", "Signed in as %s (token from %s). Reading %d repos, all branches..." % (me["login"], source, len(repos))))
        done, branches, empty, partial, bad = [0], [0], [0], [0], [0]

        def work(r):
            try:
                f, s = scan_repo(gh, r)
            except RateLimited:
                raise
            except Exception as ex:   # one odd repo must not stop the scan
                f, s = [("review", "Could not scan this repo: %s" % type(ex).__name__, "", r["full_name"])], {"branches": 0, "empty": False, "truncated": False}
            with lock:
                done[0] += 1
                branches[0] += s["branches"]; empty[0] += s["empty"]; partial[0] += s["truncated"]
            progress("  %d/%d repos  %s" % (done[0], len(repos), r["full_name"]))
            return f
        with ThreadPoolExecutor(4) as ex:
            for f in ex.map(work, repos):
                for lvl, title, detail, where in f:
                    bad[0] += lvl != "info"
                    add(lvl, "github", title, detail, where)
                    progress("")
                    show(lvl, title, detail, where)
        progress("")
        summary = "%d repos, %d branches scanned (%d empty repo(s) skipped%s)" % (
            len(repos) - empty[0], branches[0], empty[0], ", %d very large" % partial[0] if partial[0] else "")
        if DEEP:
            summary += "\nDeep: every file fingerprint, all workflows, config folders, and up to 300 commits per branch."
        if not bad[0]:
            add("clean", "github", "No AI Hulud files or suspicious commits on GitHub", summary)
            show("clean", "Nothing suspicious. " + summary.split("\n")[0], summary.partition("\n")[2])
        else:
            say("  " + c("2", summary.replace("\n", "\n  ")))
    except RateLimited as e:
        add("review", "github", "GitHub rate limit reached - scan incomplete", "Try again in %d minutes." % (e.args[0] // 60 + 1))
        show("review", "GitHub rate limit reached - the scan is incomplete", "Try again in about %d minutes." % (e.args[0] // 60 + 1))


# ---------- output ----------
def verdict(ran, skipped, took):
    worst = max([LEVELS[r["level"]][0] for r in results] or [0])
    tag = " (DEEP SCAN)" if DEEP else ""
    say(c("1", "\n" + "=" * 62))
    if not ran:
        say(c("1;33", "\u26A0\uFE0F  VERDICT%s: NOTHING WAS SCANNED - no check could run" % tag))
    elif worst == 2:
        say(c("1;31", "\U0001F6A8 VERDICT%s: AI HULUD SIGNS FOUND - treat this as an incident" % tag))
        say("\nWhat to do next (the order matters):")
        for s in ("1. Stop. Do not open the affected repo in Cursor, Claude Code, Gemini CLI or VS Code.",
                  "2. Do NOT revoke any tokens from this machine yet. AIR reports the loader arms a wipe of your\n      home folder that can fire when a stolen token is revoked.",
                  "3. Disconnect this machine from the network and back up your important files.",
                  "4. From a different, clean device: revoke all GitHub tokens, OAuth app grants, SSH and deploy keys,\n      and rotate repo/org secrets, cloud keys and npm tokens.",
                  "5. Last: delete the planted files, workflows and repos you did not create, then clean or reinstall the machine."):
            say("   " + s)
    elif worst == 1:
        say(c("1;33", "\u26A0\uFE0F  VERDICT%s: NO CONFIRMED AI HULUD, BUT %d THING(S) TO REVIEW" % (tag, sum(r["level"] == "review" for r in results))))
        say("\nNext: look at each REVIEW item. If you wrote it, it is fine - these are files that make an AI tool run\ncommands automatically, which is exactly what AI Hulud abuses. If you did not write it, treat it as suspicious.")
    else:
        say(c("1;32", "\u2705 VERDICT%s: CLEAN - no AI Hulud signs found in the checks that ran" % tag))
    say("\nRan: %s.%s%s" % (", ".join(ran) or "nothing", " Not run: " + "; ".join(skipped) + "." if skipped else "",
                            " Deep scan took %ds." % took if DEEP else ""))
    say(c("2", "Best-effort scan, not a guarantee. Keep Workspace Trust on, and review changes to .claude/.gemini/.cursor/.vscode like code."))
    say("=" * 62)
    return worst


GLYPHS = {"H": "█   █|█   █|█████|█   █|█   █", "U": "█   █|█   █|█   █|█   █| ███ ", "L": "█    |█    |█    |█    |█████",
          "D": "████ |█   █|█   █|█   █|████ ", "S": " ████|█    | ███ |    █|████ ", "C": " ████|█    |█    |█    | ████",
          "A": " ███ |█   █|█████|█   █|█   █", "N": "█   █|██  █|█ █ █|█  ██|█   █", " ": "   |   |   |   |   "}


def enable_vt():
    """Colours need a terminal that understands ANSI codes (Windows 10+ after this call; old consoles: off)."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        k = ctypes.windll.kernel32
        mode = ctypes.c_uint32()
        return bool(k.GetConsoleMode(k.GetStdHandle(-11), ctypes.byref(mode))) and bool(k.SetConsoleMode(k.GetStdHandle(-11), mode.value | 4))
    except Exception:
        return False


def banner():
    if sys.stdout.isatty() and not QUIET and shutil.get_terminal_size((80, 20)).columns >= 62:   # big banner for real terminals
        rows = ["  ".join(GLYPHS[ch].split("|")[i] for ch in "HULUD SCAN") for i in range(5)]
        say("")
        for i, row in enumerate(rows):
            say(c("36" if i < 3 else "32", "  " + row))
        say(c("1;36", "\n  AI Hulud Scanner") + c("2", "  v%s%s" % (VERSION, "  \u00b7  DEEP SCAN" if DEEP else "")))
        say(c("2", "  Read-only \u2022 No install \u2022 Nothing leaves your machine"))
        say(c("2", "  Built by Muhammad Hussain \u00b7 linkedin.com/in/mhussain360"))
    else:
        say(c("1;36", "\n  \U0001F6E1\uFE0F  %s" % TOOL) + c("2", "  v%s \u00b7 free, read-only, nothing leaves your machine" % VERSION))
        say(c("2", "     built by %s \u00b7 %s" % (AUTHOR, LINKEDIN)))


def footer():
    say("\n" + c("1;36", "  " + CREDIT))
    say(c("2", "  Found this useful? Share it so others stay safe. Indicators: AIR Security - " + SOURCE))


# ---------- guided menu (only when run with no arguments in a real terminal) ----------
def P(s=""):
    print(s)    # menu text: shown on screen, not part of the saved report


def ask(prompt, default=""):
    try:
        return input(prompt).strip() or default
    except EOFError:
        raise KeyboardInterrupt


def choose(prompt, valid, default):
    while True:
        v = ask(prompt, default)
        if v in valid:
            return v
        P("  Please type one of: " + ", ".join(valid))


def validate(token):
    try:
        st, me, _ = GitHub(token).get("/user")
    except RateLimited:
        return None, 429
    return (me.get("login"), st) if st == 200 and isinstance(me, dict) else (None, st)


def connect_menu():
    """Connect to GitHub screen. Returns (token, source, pasted) or None to skip."""
    P(c("1;36", "\nConnect to GitHub"))
    P(c("2", "  Safe: read-only (it can look, never change anything), your token is never saved, it only talks\n  to GitHub, and you can delete the token afterwards."))
    found = []
    for tok, src in find_tokens():
        login, _ = validate(tok)
        if login:
            found.append((tok, src, login))
    gh = [f for f in found if f[1] == "gh CLI"]
    env = [f for f in found if f[1] != "gh CLI"]
    P("\n  1) Use my existing GitHub login")
    P("       GitHub CLI (gh):          " + (c("32", "\u2705 found as %s" % gh[0][2]) if gh else "not found"))
    P("       GITHUB_TOKEN / GH_TOKEN:  " + (c("32", "\u2705 found as %s (%s)" % (env[0][2], env[0][1])) if env else "not set"))
    P("  2) Paste a read-only token  (I'll show you how)")
    P("  3) Skip GitHub  (scan this computer only)")
    dflt = "1" if found else "2"
    while True:
        ch = choose("\nChoose 1, 2 or 3 [%s]: " % dflt, ("1", "2", "3"), dflt)
        if ch == "3":
            return None
        if ch == "1":
            if found:
                P(c("32", "  \u2705 Using your existing login (%s)" % found[0][1]))
                return found[0][0], found[0][1], False
            P("  I couldn't find an existing login. Choose 2 to paste a token, or 3 to skip.")
            continue
        P("\n  How to make a read-only token (about a minute):")
        P("   1. Open  https://github.com/settings/personal-access-tokens/new")
        P("   2. Name it anything and set Expiration to 7 days.")
        P("   3. Repository access: All repositories.")
        P("   4. Permissions > Repository permissions: Contents = Read-only, Metadata = Read-only.")
        P("   5. Click Generate token and copy it.")
        P(c("2", "  Paste it below. You won't see it as you type, and it is never saved."))
        while True:
            tok = getpass.getpass("  Token (Enter to go back): ").strip()
            if not tok:
                break
            login, st = validate(tok)
            if login:
                P(c("1;32", "  \u2705 Connected as %s" % login))
                return tok, "the token you pasted", True
            P("  " + ("GitHub says that token isn't valid - it may be mistyped, expired or incomplete. Try again." if st in (401, 403)
                      else "I couldn't reach GitHub (HTTP %s). Check your internet connection and try again." % st))


def menu():
    """Returns a plan (Namespace) or None to exit."""
    P(c("1", "\nWhat would you like to scan?"))
    for line in ("1) Quick check of this computer + my repos   (recommended)", "2) Deep scan  (slower, more thorough)",
                 "3) This computer only", "4) My GitHub account only", "5) A specific folder", "6) Exit"):
        P("  " + line)
    ch = choose("\nType a number and press Enter [1]: ", tuple("123456"), "1")
    if ch == "6":
        return None
    home = os.path.expanduser("~")
    pl = argparse.Namespace(machine=ch in "1234" and ch != "4", local=ch in "1235", token=None, source=None, pasted=False, mention_github=ch in "124",
                            path=home, depth=10, tlimit=900 if ch == "2" else 300, max_repos=0, deep=ch == "2", deep_all=False, report=None,
                            json=False, interactive=True)
    if pl.local:
        P(c("1", "\nWhich folder should I look in?"))
        P(c("2", "  I check the code projects inside it and its sub-folders. Your home folder covers everything;\n  a smaller folder such as ~/code is quicker."))
        while True:
            pl.path = os.path.abspath(os.path.expanduser(ask("  Folder [Enter = your home folder]: ", home)))
            if os.path.isdir(pl.path):
                break
            P("  That folder doesn't exist - try again.")
    if ch in "124":
        got = connect_menu()
        if got:
            pl.token, pl.source, pl.pasted = got
        elif ch == "4":
            P("\nNothing else to scan without GitHub.")
            return None
    if ask("\nSave a report file when it finishes? (y/N): ").lower().startswith("y"):
        pl.report = "hulud_scan_report_%s.txt" % time.strftime("%Y%m%d-%H%M%S")
    P(c("2", "\nStarting the %sscan. It only reads; nothing is changed...\n" % ("deep " if pl.deep else "")))
    return pl


def execute(pl):
    global DEEP
    DEEP = pl.deep or pl.deep_all
    t0, ran, skipped = time.time(), [], []

    def timed(fn, *a):
        t = time.time()
        fn(*a)
        if DEEP:
            say(c("2", "  (this part took %.1fs)" % (time.time() - t)))
    if DEEP:
        say(c("1;36", "\nDeep scan") + c("2", " - slower: hashes every file, reads scripts for AI Hulud text, checks AI-tool, editor and startup settings."))
    if pl.machine:
        timed(check_machine); ran.append("this computer")
    if pl.local:
        if os.path.isdir(pl.path):
            timed(check_local, pl.path, pl.depth, pl.tlimit, pl.deep_all); ran.append("local repos")
        else:
            add("review", "local", "Folder not found: " + pl.path); show("review", "Folder not found: " + pl.path)
    if pl.token:
        timed(check_github, pl.token, pl.source, pl.max_repos); ran.append("GitHub account")
    elif pl.mention_github:
        skipped.append("GitHub account (%s)" % ("skipped" if pl.interactive else "no token found - see README; set GITHUB_TOKEN or sign in with the gh CLI"))
        if not pl.interactive:
            say(c("1", "\n3) Your GitHub account"))
            show("info", "Skipped: no GITHUB_TOKEN / GH_TOKEN set and no signed-in gh CLI found", "Create a read-only token (see README) to scan your repos on GitHub.")
    worst = verdict(ran, skipped, time.time() - t0)
    footer()
    if pl.report:
        try:
            with open(pl.report, "w", encoding="utf-8") as fh:    # the only file this tool ever writes, and only on request
                fh.write("\n".join(REPORT) + "\n")
            P(c("2", "\nReport saved to %s" % os.path.abspath(pl.report)))
        except OSError as e:
            P("\nCouldn't save the report: %s" % e)
    if pl.json:
        print(json.dumps({"tool": TOOL, "version": VERSION, "author": AUTHOR, "author_url": LINKEDIN, "indicators_source": SOURCE, "deep": DEEP,
                          "seconds": round(time.time() - t0, 1), "verdict": ["clean", "review", "found"][worst], "ran": ran, "not_run": skipped,
                          "results": results}, indent=2))
    if pl.interactive:
        n = sum(r["level"] == "review" for r in results)
        P(c("1", "\nIn plain English: ") + ["no signs of AI Hulud in what I checked.",
          "nothing confirmed, but %d file(s) make AI tools run commands automatically. If you wrote them, you're fine." % n,
          "something that matches AI Hulud was found. Please follow the steps above, in order, before anything else."][worst])
        if pl.pasted:
            P(c("33", "\nYou pasted a token. You can delete it now at " + TOKEN_URL))
        ask("\nPress Enter to exit...")
    return worst


def main():
    global COLOUR, QUIET, PROGRESS, DEEP
    ap = argparse.ArgumentParser(description="%s - free, read-only check for the AI Hulud agent-config malware.\nBuilt by %s - %s\n\nRun with no arguments for a guided menu." % (TOOL, AUTHOR, LINKEDIN),
                                 epilog="Found this useful? Share it so others stay safe. Source of indicators: " + SOURCE,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version="%s %s - built by %s - %s" % (TOOL, VERSION, AUTHOR, LINKEDIN))
    ap.add_argument("--machine", action="store_true", help="check this computer for ~/.cheopis etc.")
    ap.add_argument("--local", action="store_true", help="scan repos/folders on this computer")
    ap.add_argument("--github", action="store_true", help="scan your GitHub account (needs a token)")
    ap.add_argument("--deep", action="store_true", help="slower, more thorough: every file's fingerprint, hidden payloads, AI-tool/startup settings, full workflows")
    ap.add_argument("--deep-all", action="store_true", help="like --deep, and also look inside node_modules folders")
    ap.add_argument("--path", default=os.path.expanduser("~"), help="folder for --local (default: your home folder)")
    ap.add_argument("--depth", type=int, default=10, help="how deep --local looks (default 10)")
    ap.add_argument("--time-limit", type=int, default=0, help="seconds --local may run (default 300, deep 900)")
    ap.add_argument("--max-repos", type=int, default=0, help="limit the number of GitHub repos (default: all)")
    ap.add_argument("--report", metavar="FILE", help="also save the results as a text file")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON only")
    ap.add_argument("--no-colour", "--no-color", action="store_true", help="plain text, no colours")
    ap.add_argument("--no-progress", action="store_true", help="hide the live progress line")
    a = ap.parse_args()
    interactive = len(sys.argv) == 1 and sys.stdin.isatty() and sys.stdout.isatty()
    QUIET, PROGRESS = a.json, not a.no_progress
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    COLOUR = (enable_vt() and not a.no_colour and not os.environ.get("NO_COLOR") and (sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))))
    if interactive:
        banner()
        pl = menu()
        if pl is None:
            P("\nOK, nothing was scanned. Bye!")
            ask("\nPress Enter to exit...")
            return 0
    else:
        DEEP = a.deep or a.deep_all
        explicit = a.machine or a.local or a.github
        token, source = find_token() if (a.github or not explicit) else (None, None)
        pl = argparse.Namespace(machine=a.machine or not explicit, local=a.local or not explicit, token=token, source=source, pasted=False,
                                mention_github=a.github or not explicit, path=os.path.abspath(a.path), depth=a.depth, deep=DEEP, deep_all=a.deep_all,
                                tlimit=a.time_limit or (900 if DEEP else 300), max_repos=a.max_repos, report=a.report, json=a.json, interactive=False)
        banner()
    return execute(pl)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped. Nothing was changed.")
        sys.exit(130)
