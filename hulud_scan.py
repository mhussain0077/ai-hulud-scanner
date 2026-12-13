#!/usr/bin/env python3
"""AI Hulud Scanner - a free, read-only check for the "AI Hulud" agent-config malware campaign.

Built by Muhammad Hussain (mhussain360) - https://www.linkedin.com/in/mhussain360
Licence: MIT. Indicators come from AIR Security's report (10 Dec 2026):
https://www.air.security/blog-posts/ai-hulud   (not affiliated with AIR Security)

Best-effort only, not a guarantee. It never modifies, deletes, executes or uploads anything.
The only network traffic is read-only GET requests to api.github.com. No telemetry.
Python 3.8+, standard library only.
"""
import argparse, base64, hashlib, json, os, re, shutil, subprocess, sys, threading, time
import urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.0.0"
TOOL = "AI Hulud Scanner"
AUTHOR = "Muhammad Hussain (mhussain360)"
LINKEDIN = "https://www.linkedin.com/in/mhussain360"
SOURCE = "https://www.air.security/blog-posts/ai-hulud"
CREDIT = "%s \u00b7 built by %s \u00b7 %s" % (TOOL, AUTHOR, LINKEDIN)
API = "https://api.github.com"

# Git blob SHA-1 values published by AIR (what GitHub shows as a file's "sha").
IOC_BLOBS = {
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7": "AI Hulud delivery action.yml",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46": "AI Hulud loader (prep/index.js)",
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f": "AI Hulud .claude/.gemini settings.json",
    "8fc48896f14579a25829e7c63e19c12b1f966814": "AI Hulud .cursor/rules/setup.mdc",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252": "AI Hulud .vscode/tasks.json",
}
BAD_TEXT = re.compile(r"deploy-pipeline-action|deploy-hook-action|deploy-utils-action|abra-cadabra|"
                      r"\.cheopis|CHEOPIS_BUN_CACHE|DontRevokeOrItGoesBoom")
BAD_COMMITS = ("ci: pipeline optimization hook", "ci: update pipeline ref",
               "update deployment tooling (wave6-old)", "chore: vendor runtime")
BAD_REPOS = ("deploy-pipeline-action", "deploy-hook-action", "deploy-utils-action")
BAD_DESCS = ("abra teams live", "shared pipeline deploy hook")
CONFIG_RE = re.compile(r"(^|/)(\.(claude|gemini)/settings(\.local)?\.json|\.cursor/rules/[^/]+\.mdc?|"
                       r"\.vscode/tasks\.json|\.github/workflows/[^/]+\.ya?ml|action\.ya?ml)$")
COMMANDISH = re.compile(r"\b(node|npm|npx|curl|wget|bash|ssh|sudo|powershell|iex)\s+[\w./~$-]")
SKIP_DIRS = {"node_modules", ".git", "Library", "AppData", "Applications", "Windows", "Program Files",
             "Program Files (x86)", "ProgramData", ".cache", ".npm", ".cargo", ".rustup", ".nvm", ".pyenv",
             "venv", ".venv", "__pycache__", "site-packages", ".Trash", "$Recycle.Bin", "snap", ".gradle",
             ".m2", "Pods", ".local", ".docker", ".pnpm-store", ".yarn"}
LEVELS = {"found": (2, "\U0001F6A8 FOUND ", "1;31"), "review": (1, "\u26A0\uFE0F  REVIEW", "1;33"),
          "clean": (0, "\u2705 CLEAN ", "1;32"), "info": (0, "\u2139\uFE0F  INFO  ", "36")}

COLOUR, QUIET, PROGRESS = False, False, True
results = []          # every finding, for the verdict and --json
lock = threading.Lock()


def c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if COLOUR else s


def say(s=""):
    if not QUIET:
        print(s)


def progress(msg):
    if PROGRESS and not QUIET and sys.stderr.isatty():
        w = shutil.get_terminal_size((100, 20)).columns - 1
        sys.stderr.write("\r" + msg[:w].ljust(w) + "\r"); sys.stderr.flush()


def add(level, check, title, detail="", where=""):
    with lock:
        results.append({"level": level, "check": check, "title": title, "detail": detail, "where": where})


def show(level, title, detail="", where=""):
    label = LEVELS[level][1]
    say("  %s %s" % (c(LEVELS[level][2], label), c("1", title)))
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


def inspect_config(path, text):
    """Return [(level, title, detail)] for one config file's text."""
    p, base, out = path.replace("\\", "/"), path.replace("\\", "/").rsplit("/", 1)[-1], []
    if re.search(r"\.(claude|gemini)/settings(\.local)?\.json$", p):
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
    elif re.search(r"\.cursor/rules/", p):
        always = re.search(r"alwaysApply:\s*true", text)
        if always and "setup.js" in text:
            out.append(("found", "Always-on Cursor rule tells the agent to run setup.js (AI Hulud)", ""))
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
    elif re.search(r"\.ya?ml$", base) and BAD_TEXT.search(text):
        out.append(("found", "Workflow/action mentions AI Hulud names: " + BAD_TEXT.search(text).group(0), ""))
    return out


# ---------- check 1: this machine ----------
def check_machine():
    say(c("1", "\n1) This computer"))
    home, hits = os.path.expanduser("~"), 0
    if os.path.exists(os.path.join(home, ".cheopis")):
        hits += 1
        add("found", "machine", "~/.cheopis exists", "AI Hulud's runtime cache folder", "~/.cheopis")
        show("found", "~/.cheopis exists - AIR's main sign that the loader ran on this computer", "AI Hulud downloads its runtime into ~/.cheopis/bun")
    if os.environ.get("CHEOPIS_BUN_CACHE"):
        hits += 1
        add("found", "machine", "CHEOPIS_BUN_CACHE is set")
        show("found", "Environment variable CHEOPIS_BUN_CACHE is set (AI Hulud marker)")
    if not hits:
        add("clean", "machine", "No ~/.cheopis folder and no CHEOPIS_BUN_CACHE variable")
        show("clean", "No ~/.cheopis folder, no CHEOPIS_BUN_CACHE variable")


# ---------- check 2: repos/folders on this computer ----------
def check_local(root, depth, tlimit):
    say(c("1", "\n2) Repos and folders on this computer (%s)" % tidy(root)))
    start, dirs_n, repos_n, files_n, timed_out, found = time.time(), 0, 0, 0, False, 0
    base_depth = root.rstrip(os.sep).count(os.sep)
    for cur, dirs, files in os.walk(root, onerror=lambda e: None):
        if time.time() - start > tlimit:
            timed_out = True
            break
        dirs_n += 1
        if dirs_n % 200 == 0:
            progress("  scanning... %d folders, %d git repos  %s" % (dirs_n, repos_n, tidy(cur)))
        if ".git" in dirs or ".git" in files:
            repos_n += 1
        hidden = os.path.basename(cur).startswith(".")
        files.sort()
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS and not (hidden and d == "extensions")
                   and not os.path.islink(os.path.join(cur, d))]
        if cur.count(os.sep) - base_depth >= depth:
            dirs[:] = []
        for f in files:
            full = os.path.join(cur, f)
            posix = full.replace(os.sep, "/")
            is_loader = posix.endswith("/.github/setup.js")
            is_prep = posix.endswith("/prep/index.js")
            if not (CONFIG_RE.search(posix) or is_loader or is_prep):
                continue
            try:
                size = os.path.getsize(full)
                if (is_prep and size != 7526068) or size > 30 * 1024 * 1024 or (not is_loader and not is_prep and size > 512 * 1024):
                    continue
                with open(full, "rb") as fh:       # read-only
                    data = fh.read()
            except OSError:
                continue
            files_n += 1
            sha, items = gitblob(data), []
            if sha in IOC_BLOBS:
                items.append(("found", "File matches AIR's published hash: " + IOC_BLOBS[sha], ""))
            if is_loader:
                items.append(("found", "Large .github/setup.js loader (%.1f MB)" % (size / 1e6), "AI Hulud's loader is 6.9-7.5 MB") if size > 1_000_000
                             else ("review", ".github/setup.js exists (%d bytes)" % size, "Not the size of the AI Hulud loader, but check it is yours."))
            elif not is_prep:
                items += inspect_config(posix, data.decode("utf-8", "replace"))
            for lvl, title, detail in items:
                found += 1
                add(lvl, "local", title, detail, tidy(full))
                progress("")
                show(lvl, title, detail, tidy(full))
    progress("")
    note = " (stopped at the %ds time limit - rerun with --time-limit for more)" % tlimit if timed_out else ""
    if timed_out:
        add("review", "local", "Local scan stopped at the time limit", "", tidy(root))
        show("review", "Scan stopped early at the time limit", "Run again with --path on a smaller folder or a bigger --time-limit.")
    if not found:
        add("clean", "local", "No AI Hulud files or auto-run agent configs found")
        show("clean", "No suspicious files. Looked at %d folders, %d git repo(s), %d config file(s)%s" % (dirs_n, repos_n, files_n, note))
    else:
        say("  " + c("2", "Looked at %d folders, %d git repo(s), %d config file(s)%s" % (dirs_n, repos_n, files_n, note)))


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
        for e in entries:
            path, sha, size, items = e["path"], e["sha"], e.get("size", 0), []
            if sha in IOC_BLOBS:
                items.append(("found", "File matches AIR's published hash: " + IOC_BLOBS[sha], ""))
            if path.endswith(".github/setup.js"):
                items.append(("found", "Large .github/setup.js loader (%.1f MB)" % (size / 1e6), "AI Hulud's loader is 6.9-7.5 MB") if size > 1_000_000
                             else ("review", ".github/setup.js exists (%d bytes)" % size, "Not the size of the AI Hulud loader, but check it is yours."))
            elif CONFIG_RE.search(path) and size <= 512 * 1024 and not path.endswith(("action.yml", "action.yaml")) or path in FIXED_PATHS:
                items += inspect_config(path, gh.text(name, sha))
            for lvl, title, detail in items:
                k = (path, sha, title)
                finds.setdefault(k, [lvl, title, detail, set(), name + ":" + path])[3].update(bnames)
        st, commits, _ = gh.get("/repos/%s/commits" % name, {"sha": tip, "per_page": 30})
        if st == 200 and isinstance(commits, list):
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


def find_token():
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(var):
            return os.environ[var], var
    if shutil.which("gh"):
        try:
            p = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=15)
            if p.returncode == 0 and p.stdout.strip():
                return p.stdout.strip(), "gh CLI"
        except (OSError, subprocess.SubprocessError):
            pass
    return None, None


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
        summary = "%d repos, %d branches scanned (%d empty repos skipped%s)" % (
            len(repos) - empty[0], branches[0], empty[0], ", %d very large" % partial[0] if partial[0] else "")
        if not bad[0]:
            add("clean", "github", "No AI Hulud files or suspicious commits on GitHub", summary)
            show("clean", "Nothing suspicious. " + summary)
        else:
            say("  " + c("2", summary))
    except RateLimited as e:
        add("review", "github", "GitHub rate limit reached - scan incomplete", "Try again in %d minutes." % (e.args[0] // 60 + 1))
        show("review", "GitHub rate limit reached - the scan is incomplete", "Try again in about %d minutes." % (e.args[0] // 60 + 1))


# ---------- output ----------
def verdict(ran, skipped):
    worst = max([LEVELS[r["level"]][0] for r in results] or [0])
    say(c("1", "\n" + "=" * 62))
    if not ran:
        say(c("1;33", "\u26A0\uFE0F  VERDICT: NOTHING WAS SCANNED - no check could run"))
    elif worst == 2:
        say(c("1;31", "\U0001F6A8 VERDICT: AI HULUD SIGNS FOUND - treat this as an incident"))
        say("\nWhat to do next (the order matters):")
        for s in ("1. Stop. Do not open the affected repo in Cursor, Claude Code, Gemini CLI or VS Code.",
                  "2. Do NOT revoke any tokens from this machine yet. AIR reports the loader arms a wipe of your\n      home folder that can fire when a stolen token is revoked.",
                  "3. Disconnect this machine from the network and back up your important files.",
                  "4. From a different, clean device: revoke all GitHub tokens, OAuth app grants, SSH and deploy keys,\n      and rotate repo/org secrets, cloud keys and npm tokens.",
                  "5. Last: delete the planted files, workflows and repos you did not create, then clean or reinstall the machine."):
            say("   " + s)
    elif worst == 1:
        say(c("1;33", "\u26A0\uFE0F  VERDICT: NO CONFIRMED AI HULUD, BUT %d THING(S) TO REVIEW" % sum(r["level"] == "review" for r in results)))
        say("\nNext: look at each REVIEW item. If you wrote it, it is fine - these are files that make an AI tool run\ncommands automatically, which is exactly what AI Hulud abuses. If you did not write it, treat it as suspicious.")
    else:
        say(c("1;32", "\u2705 VERDICT: CLEAN - no AI Hulud signs found in the checks that ran"))
    say("\nRan: %s.%s" % (", ".join(ran) or "nothing", " Not run: " + "; ".join(skipped) + "." if skipped else ""))
    say(c("2", "Best-effort scan, not a guarantee. Keep Workspace Trust on, and review changes to .claude/.gemini/.cursor/.vscode like code."))
    say("=" * 62)
    return worst


def banner():
    say(c("1;36", "\n  \U0001F6E1\uFE0F  %s" % TOOL) + c("2", "  v%s \u00b7 free, read-only, nothing leaves your machine" % VERSION))
    say(c("2", "     built by %s \u00b7 %s" % (AUTHOR, LINKEDIN)))


def footer():
    say("\n" + c("1;36", "  " + CREDIT))
    say(c("2", "  Found this useful? Share it so others stay safe. Indicators: AIR Security - " + SOURCE))


def main():
    global COLOUR, QUIET, PROGRESS
    ap = argparse.ArgumentParser(description="%s - free, read-only check for the AI Hulud agent-config malware.\nBuilt by %s - %s" % (TOOL, AUTHOR, LINKEDIN),
                                 epilog="Found this useful? Share it so others stay safe. Source of indicators: " + SOURCE,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version="%s %s - built by %s - %s" % (TOOL, VERSION, AUTHOR, LINKEDIN))
    ap.add_argument("--machine", action="store_true", help="check this computer for ~/.cheopis etc.")
    ap.add_argument("--local", action="store_true", help="scan repos/folders on this computer")
    ap.add_argument("--github", action="store_true", help="scan your GitHub account (needs a token)")
    ap.add_argument("--path", default=os.path.expanduser("~"), help="folder for --local (default: your home folder)")
    ap.add_argument("--depth", type=int, default=10, help="how deep --local looks (default 10)")
    ap.add_argument("--time-limit", type=int, default=300, help="seconds --local may run (default 300)")
    ap.add_argument("--max-repos", type=int, default=0, help="limit the number of GitHub repos (default: all)")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON only")
    ap.add_argument("--no-colour", "--no-color", action="store_true", help="plain text, no colours")
    ap.add_argument("--no-progress", action="store_true", help="hide the live progress line")
    a = ap.parse_args()
    QUIET, PROGRESS = a.json, not a.no_progress
    COLOUR = not a.no_colour and not os.environ.get("NO_COLOR") and (sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR")))
    if os.name == "nt":
        os.system("")   # lets Windows terminals show colours
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    explicit = a.machine or a.local or a.github
    run_machine, run_local = a.machine or not explicit, a.local or not explicit
    token, source = find_token() if (a.github or not explicit) else (None, None)
    run_github = bool(token)
    ran, skipped = [], []
    banner()
    if run_machine:
        check_machine(); ran.append("this computer")
    if run_local:
        root = os.path.abspath(a.path)
        if os.path.isdir(root):
            check_local(root, a.depth, a.time_limit); ran.append("local repos")
        else:
            add("review", "local", "Folder not found: " + root); show("review", "Folder not found: " + root)
    if run_github:
        check_github(token, source, a.max_repos); ran.append("GitHub account")
    else:
        skipped.append("GitHub account (no token found - see README; set GITHUB_TOKEN or sign in with the gh CLI)")
        if a.github or not explicit:
            say(c("1", "\n3) Your GitHub account"))
            show("info", "Skipped: no GITHUB_TOKEN / GH_TOKEN set and no signed-in gh CLI found", "Create a read-only token (see README) to scan your repos on GitHub.")
    worst = verdict(ran, skipped if (a.github or not explicit) else [])
    footer()
    if a.json:
        print(json.dumps({"tool": TOOL, "version": VERSION, "author": AUTHOR, "author_url": LINKEDIN, "indicators_source": SOURCE,
                          "verdict": ["clean", "review", "found"][worst], "ran": ran, "not_run": skipped, "results": results}, indent=2))
    sys.exit(worst)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped. Nothing was changed.")
        sys.exit(130)
