# AI Hulud Scanner

A free, single-file, **read-only** checker for the **"AI Hulud"** malware campaign, which plants poisoned AI-agent config files (Claude Code, Gemini CLI, Cursor, VS Code) in GitHub repositories. Download it, run it, and just **pick from a menu**. There is nothing to type and nothing to install.

Built by **Muhammad Hussain ([mhussain360](https://www.linkedin.com/in/mhussain360))**. If it helps you, share it so others stay safe.

![The guided menu](screenshots/menu_example.png)

## Quick start

1. Make sure you have Python 3.8 or newer (it is already on most Macs and Linux machines; on Windows get it from [python.org](https://www.python.org/downloads/)).
2. Download the script, then run it and **choose from the menu**.

**Mac**: paste this one line into Terminal:
```bash
curl -O https://raw.githubusercontent.com/mhussain0077/ai-hulud-scanner/main/hulud_scan.py && python3 hulud_scan.py
```

**Windows**: download [hulud_scan.py](https://raw.githubusercontent.com/mhussain0077/ai-hulud-scanner/main/hulud_scan.py) (right-click, Save link as), then **double-click it**. A window opens with the menu and stays open until you press Enter. If double-clicking does nothing, open PowerShell in the folder and run `python hulud_scan.py`.

**Linux**:
```bash
curl -O https://raw.githubusercontent.com/mhussain0077/ai-hulud-scanner/main/hulud_scan.py && python3 hulud_scan.py
```

You can also click **Code, Download ZIP** at the top of [the repository](https://github.com/mhussain0077/ai-hulud-scanner) and run the unzipped file.

## The menu

When you run it with no options, it asks what you want to scan:

```text
What would you like to scan?
  1) Quick check of this computer + my repos   (recommended)
  2) Deep scan  (slower, more thorough)
  3) This computer only
  4) My GitHub account only
  5) A specific folder
  6) Exit
```

It then asks which folder to look in (press Enter for your home folder), how to connect to GitHub if you chose a GitHub scan, and whether you want a report file. While it works you see progress; at the end you get a plain-English summary, what to do next, and a prompt to press Enter, so the window does not vanish.

### Connecting to GitHub

![Connect to GitHub](screenshots/connect_github.png)

1. **Use my existing GitHub login.** If you already use the GitHub CLI (`gh`) or have a `GITHUB_TOKEN` / `GH_TOKEN` set, it finds it and shows "found as your-username". Just press Enter.
2. **Paste a read-only token.** It walks you through making one (about a minute): open <https://github.com/settings/personal-access-tokens/new>, set expiry to 7 days, Repository access **All repositories**, and give **Contents: Read-only** and **Metadata: Read-only**. Paste it when asked; you will not see it as you type. It checks the token, says "Connected as your-username", and never saves it. Delete the token on GitHub afterwards (it reminds you).
3. **Skip GitHub.** Scan only this computer.

The scanner only ever sends read (GET) requests to GitHub. Read-only really means read-only.

![Example scan](screenshots/example_full_run.png)

## Is it safe to run?

Yes. It was built to be safe to run on any machine:

- **Read-only.** It only reads files and folder names. It never changes, deletes, uploads or runs anything, and never executes code from any repo.
- **No install, no dependencies.** One Python file using only the standard library, so there is nothing extra to download or trust.
- **Short and auditable.** About 900 lines of plain Python. Open `hulud_scan.py` and read it before you run it.
- **Your token stays yours.** It never prints, saves or sends a token anywhere except GitHub's own API. A read-only token is all it needs.
- **Nothing leaves your machine** except read requests to `api.github.com` (only for the GitHub check). No telemetry, no analytics, no other servers.

## What it checks

| # | Check | Looks for |
|---|---|---|
| 1 | **This computer** | `~/.cheopis` (the loader's runtime cache) and the `CHEOPIS_BUN_CACHE` variable |
| 2 | **Repos on this computer** | Walks a folder for `.github/setup.js` over 1 MB, `.claude` / `.gemini` `settings.json` hooks that run the loader, `.cursor/rules/setup.mdc`, `.vscode/tasks.json` tasks that run on folder open, workflows using `deploy-pipeline-action`, and AIR's published file hashes |
| 3 | **Your GitHub account** | Every repo your token can see (owned, collaborator, organisations), **all branches**: the same files and hashes, AI Hulud's repository names and descriptions, its marker commit message, and commits that copy the previous commit's message *and* date (its disguise) |

Each result is shown as **✅ CLEAN**, **⚠️ REVIEW** (a file that makes an AI tool run commands automatically but is not AI Hulud, which is fine if you wrote it) or **🚨 FOUND** (a confirmed AI Hulud sign), followed by a verdict and what to do next.

## Deep scan

Choose **2) Deep scan** in the menu (or run `python3 hulud_scan.py --deep`). It is **slower**, because it reads far more, and it is meant for when you want extra certainty.

**Why a normal scan already works:** AI Hulud's triggers have to sit in fixed, well-known places for the tools to run them (`.claude/settings.json`, `.cursor/rules`, `.vscode/tasks.json` and so on), and those places are always checked. **What deep adds** is hunting for payloads that were renamed or hidden somewhere else:

- **Fingerprints for every file**, whatever it is called, compared with AIR's published hashes (on your computer and on every branch of every GitHub repo).
- **Content checks** of script and config files for AI Hulud's text markers, plus a flag for heavily obfuscated or oversized JavaScript hiding in config folders.
- **Agent and editor settings anywhere** (`.claude`, `.gemini`, `.cursor`, `.vscode`, `.windsurf`, `.continue`, MCP configs, hooks, always-on rules, `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`), including your **user-level** settings.
- **Startup and persistence spots**: shell profiles, macOS LaunchAgents, Linux autostart and systemd user units, the Windows Startup folder and Run keys (read only). Cron is not read, because that would mean running a command.
- **GitHub in depth**: every file fingerprint, all workflows, small files in config folders, and up to 300 commits per branch.

Add `--deep-all` to look inside `node_modules` as well (much slower).

![Deep scan on harmless dummy files](screenshots/detection_run.png)

*Deep scan against harmless dummy files made for testing (not real malware).*

## Command-line options

Everything in the menu is also available as options, for people who prefer them. If you give any option, it skips the menu and never prompts.

```text
--machine / --local / --github   run only the checks you name
--deep                           the deep scan described above
--path ~/code                    scan a specific folder instead of your home folder
--report FILE                    also save a plain-text report to FILE
--json                           JSON output only
--no-colour, --no-progress       plain output
--version, --help                everything else
```

Exit codes: `0` clean, `1` review items, `2` AI Hulud found.

For a non-interactive GitHub scan, set a token first (`GITHUB_TOKEN` or `GH_TOKEN`); it also falls back to `gh auth token`:

```bash
export GITHUB_TOKEN=github_pat_xxxxxxxx     # Mac / Linux
python3 hulud_scan.py --github --deep
```
```powershell
$env:GITHUB_TOKEN = "github_pat_xxxxxxxx"   # Windows PowerShell
python hulud_scan.py --github --deep
```

A token from the `gh` CLI usually carries write access, but the scanner only ever sends read (GET) requests, which you can confirm in the source. A fine-grained read-only token is the safest choice.

## What is AI Hulud?

AI coding tools read small hidden settings files inside a project folder, and some of those files can run a command automatically when you open the folder. AI Hulud steals GitHub tokens, uses them to slip such files into the victim's repos, and points them at a ~7 MB credential stealer (`.github/setup.js`). Anyone who clones one of those repos and opens it in an AI coding tool can run the stealer without knowing. Full write-up by AIR Security: <https://www.air.security/blog-posts/ai-hulud>

## If it says FOUND

1. Do not open the affected repo in Cursor, Claude Code, Gemini CLI or VS Code.
2. **Do not revoke tokens from the affected computer first.** AIR reports the loader arms a wipe of your home folder that can fire when a stolen token is revoked.
3. Disconnect the machine from the network and back up your important files.
4. From a different, clean device, revoke every GitHub token, OAuth grant, SSH key and deploy key, and rotate repository and organisation secrets, cloud keys and npm tokens.
5. Last, delete the planted files, injected workflow steps and any repositories you did not create, then clean or reinstall the machine.

## Privacy

- **Read-only.** It never modifies, deletes, executes or uploads anything, and never runs code from any repo. It only opens files to read them.
- **It writes a file only if you ask.** A report file is created only when you answer "y" to the menu question or pass `--report`. It lists the paths and repository names it flagged, so treat it as private before sharing it.
- **Nothing leaves your machine** except read (GET) requests to `api.github.com`, and only if you run a GitHub check. No telemetry, no analytics, no other servers.
- It uses only the Python standard library and is a single file you can read before you run it.

## Limits and disclaimer

This is a best-effort tool, **not a guarantee**. It looks for the indicators AIR Security had published by 10 December 2026; a variant or an already-cleaned machine may not be caught (deep mode narrows the gap but does not close it), and a clean result does not prove you are safe. GitHub's own security log and your list of tokens and authorised apps are worth checking by hand too. It is provided "as is" under the MIT licence. It is an independent tool and is **not affiliated with or endorsed by AIR Security**; thanks to AIR Research Lab for publishing the indicators.

Notes: the hashes AIR publishes are git blob SHA-1 values (what GitHub shows as a file's "sha"), so the scanner computes that same value locally. On macOS, the first scan of your home folder may trigger permission prompts for Documents or Desktop; you can decline and choose a specific folder instead.

---
Built by Muhammad Hussain (mhussain360) · <https://www.linkedin.com/in/mhussain360>
