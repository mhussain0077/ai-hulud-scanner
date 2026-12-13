# AI Hulud Scanner

A free, single-file, **read-only** checker for the **"AI Hulud"** malware campaign, which plants poisoned AI-agent config files (Claude Code, Gemini CLI, Cursor, VS Code) in GitHub repositories.

Built by **Muhammad Hussain ([mhussain360](https://www.linkedin.com/in/mhussain360))**. If it helps you, share it so others stay safe.

## Is it safe to run?

Yes. It was built to be safe to run on any machine:

- **Read-only.** It only reads files and folder names. It never changes, deletes, uploads or runs anything, and never executes code from any repo.
- **No install, no dependencies.** One Python file using only the standard library, so there is nothing extra to download or trust.
- **Short and auditable.** About 500 lines of plain Python. Open `hulud_scan.py` and read it before you run it.
- **Your token stays yours.** It never asks you to paste a token into the script, and never prints, saves or sends it anywhere except GitHub's own API. A read-only token is all it needs.
- **Nothing leaves your machine** except read requests to `api.github.com` (only for the GitHub check). No telemetry, no analytics, no other servers.

## See it in action

**Example scan** (sample names only, for illustration):

![Example scan with sample names](screenshots/example_full_run.png)

**Detection test on harmless dummy files** (fake files made for testing, not real malware):

![Detection test on harmless dummy files](screenshots/detection_run.png)

## Download and run

You need Python 3.8 or newer. There is nothing to install. Two easy ways to get the file:

**Option 1: Download ZIP.** Click **Code → Download ZIP** at the top of [the repository](https://github.com/mhussain0077/ai-hulud-scanner), unzip it, open a terminal in the unzipped folder and run it (see below).

**Option 2: Download just the script.**

Mac / Linux:
```bash
curl -O https://raw.githubusercontent.com/mhussain0077/ai-hulud-scanner/main/hulud_scan.py
```
Windows (PowerShell):
```powershell
Invoke-WebRequest https://raw.githubusercontent.com/mhussain0077/ai-hulud-scanner/main/hulud_scan.py -OutFile hulud_scan.py
```

Then run it:

**Mac / Linux**
```bash
python3 hulud_scan.py
```

**Windows (PowerShell)**
```powershell
python hulud_scan.py
```

## What is AI Hulud?

AI coding tools read small hidden settings files inside a project folder, and some of those files can run a command automatically when you open the folder. AI Hulud steals GitHub tokens, uses them to slip such files into the victim's repos, and points them at a ~7 MB credential stealer (`.github/setup.js`). Anyone who clones one of those repos and opens it in an AI coding tool can run the stealer without knowing. Full write-up by AIR Security: <https://www.air.security/blog-posts/ai-hulud>

## What it checks

| # | Check | Looks for |
|---|---|---|
| 1 | **This computer** | `~/.cheopis` (the loader's runtime cache) and the `CHEOPIS_BUN_CACHE` variable |
| 2 | **Repos on this computer** | Walks a folder (your home folder by default) for `.github/setup.js` over 1 MB, `.claude` / `.gemini` `settings.json` hooks that run the loader, `.cursor/rules/setup.mdc`, `.vscode/tasks.json` tasks that run on folder open, workflows using `deploy-pipeline-action`, and AIR's published file hashes |
| 3 | **Your GitHub account** | Every repo your token can see (owned, collaborator, organisations), **all branches**: the same files and hashes, AI Hulud's repository names and descriptions, its marker commit message, and commits that copy the previous commit's message *and* date (its disguise) |

Each result is shown as **✅ CLEAN**, **⚠️ REVIEW** (a file that makes an AI tool run commands automatically but is not AI Hulud, which is fine if you wrote it) or **🚨 FOUND** (a confirmed AI Hulud sign), followed by a verdict and what to do next.

Exit codes: `0` clean, `1` review items, `2` AI Hulud found. Add `--json` for machine-readable output.

## Options

By default it runs checks 1 and 2, and check 3 when it can find a GitHub token. Useful options:

```text
--machine / --local / --github   run only the checks you name
--path ~/code                    scan a specific folder instead of your home folder
--json                           JSON output only
--no-colour, --no-progress       plain output
--help                           everything else
```

## Scanning your GitHub account (read-only token)

The script never asks you to paste a token into it, and never prints or stores one. It looks for a token in `GITHUB_TOKEN` or `GH_TOKEN`, then falls back to `gh auth token` if you have the GitHub CLI signed in.

Safest option, a fine-grained read-only token:

1. GitHub, Settings, Developer settings, Personal access tokens, **Fine-grained tokens**, Generate new token.
2. Resource owner: you (make a second token if you also want an organisation scanned). Repository access: **All repositories**. Expiry: 7 days.
3. Repository permissions: **Contents: Read-only** (Metadata: Read-only is added automatically). Nothing else.
4. Then:

```bash
export GITHUB_TOKEN=github_pat_xxxxxxxx     # Mac / Linux
python3 hulud_scan.py --github
```
```powershell
$env:GITHUB_TOKEN = "github_pat_xxxxxxxx"   # Windows PowerShell
python hulud_scan.py --github
```

Delete the token afterwards. A token from the `gh` CLI also works, but it usually carries write access; the scanner only ever sends read (GET) requests, which you can confirm in the source.

## If it says FOUND

1. Do not open the affected repo in Cursor, Claude Code, Gemini CLI or VS Code.
2. **Do not revoke tokens from the affected computer first.** AIR reports the loader arms a wipe of your home folder that can fire when a stolen token is revoked.
3. Disconnect the machine from the network and back up your important files.
4. From a different, clean device, revoke every GitHub token, OAuth grant, SSH key and deploy key, and rotate repository and organisation secrets, cloud keys and npm tokens.
5. Last, delete the planted files, injected workflow steps and any repositories you did not create, then clean or reinstall the machine.

## Privacy

- **Read-only.** It never modifies, deletes, executes or uploads anything, and never runs code from any repo. It only opens files to read them.
- **Nothing leaves your machine** except read (GET) requests to `api.github.com`, and only if you run check 3. No telemetry, no analytics, no other servers.
- It uses only the Python standard library, and it is a single file of about 500 lines, so you can read it before you run it.

## Limits and disclaimer

This is a best-effort tool, **not a guarantee**. It looks for the indicators AIR Security had published by 10 December 2026; a variant, a renamed file or an already-cleaned machine will not be caught, and a clean result does not prove you are safe. GitHub's own security log and your list of tokens and authorised apps are worth checking by hand too. It is provided "as is" under the MIT licence. It is an independent tool and is **not affiliated with or endorsed by AIR Security**; thanks to AIR Research Lab for publishing the indicators.

Notes: the hashes AIR publishes are git blob SHA-1 values (what GitHub shows as a file's "sha"), so the scanner computes that same value locally. On macOS, the first scan of your home folder may trigger permission prompts for Documents or Desktop; you can decline and scan specific folders with `--path`.

---
Built by Muhammad Hussain (mhussain360) · <https://www.linkedin.com/in/mhussain360>
