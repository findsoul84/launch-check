---
name: launch-check
description: Pre-launch check of a whole web or app project before it goes live - finds bugs, leaked secrets (API keys, .env files in git), common security holes and vulnerable dependencies across the entire project (not only the last change), then explains everything in plain words, sorted into fix now / fix before launch / later, and fixes only what the user approves. Use when the user has finished (or nearly finished) a site, app or service and asks to check it before launch, deploy, publish or sharing, asks whether their code has errors or is secure, wants a code review and a security review together, or types /launch-check. Also for "출시 전 점검", "배포 전에 확인", "오류 없는지 봐줘", "보안 괜찮아?", "코드 점검", "다 만들었는데 확인해줘".
---

# Launch check

One pass over the whole project that a non-developer can act on: is anything broken, is anything secret exposed, is anything easy to attack. The built-in `/code-review` and `/security-review` look at the latest changes by default; a finished project often has none left, so this skill points the review at the whole project and adds checks they do not run (secrets in files and in git history, dependency audits, build and tests).

Everything stays on this machine. Never paste code, file contents or secrets into a web search or any outside service. The only network use is a dependency audit command (it sends package names and versions to that package registry), and only after saying so.

The script is `scripts/scan.py` in this skill's base directory (Python 3.8+, no packages).

## 1. Find the project and scan it

Work in the project the user means: the current folder unless they name another. Confirm it is a project (code files, a `package.json`, `pyproject.toml`, ...). If the folder is the home folder or holds many unrelated projects, ask which one.

```bash
python3 "<this skill's base directory>/scripts/scan.py" "<project folder>"
```

It prints facts (git, branch, uncommitted changes, remotes, file types), then four lists: secrets written in files, secret files (tracked, about to be added, or still in git history), dependency manifests with their audit command, and code hints. `--json` gives the same as JSON.

Hints are pattern matches, not findings. Read every hint in its file before it goes in the report, and drop the false ones (an `innerHTML` that only sets a fixed icon, a `child_process` import used with fixed arguments). Files the project copied in from a library or design kit (a `vendor/`, `assets/` kit, minified bundles) are third-party: mention them once at most, never as the user's bug.

## 2. Review the code for bugs

Invoke the built-in `code-review` skill with the project folder as its target, so it reviews the whole project rather than the last diff (for example args `medium <project folder>`). Use the max or ultra level only if the user asks for it. If the project has uncommitted changes or an unmerged branch, also invoke `security-review` for those changes.

If those skills are not available, review it yourself: start from the entry points (pages, routes, API handlers, the main script) and follow the main user flows; look for crashes, wrong logic, unhandled errors, and data that can be lost.

## 3. Check security across the whole project

Go through each item for the parts this project has; skip what does not apply.

- **Secrets:** every secret from the scan. Is the file tracked? Is there a remote (it may already be public)? Keys used in browser code are public by design only if the provider says so (a Firebase web config, a Supabase anon key, a Stripe publishable key); anything secret, service-role or admin is not.
- **Login and permissions:** can a user read or change another user's data by changing an id in a URL or request? Are admin pages and API routes checked on the server, not only hidden in the interface?
- **Input:** user input reaching SQL, shell commands, `eval`, raw HTML, file paths or redirects without checks.
- **Database rules:** Firebase or Supabase rules that let anyone read or write; Supabase tables without row level security.
- **Configuration:** debug mode in production, CORS open to every site with credentials, HTTPS checks turned off, error pages that show stack traces.
- **Uploads and payments:** file type and size limits; prices and amounts taken from the server, never from the browser.
- **Dependencies:** tell the user the audit command sends package names to the registry, then run it if the tool is installed (`npm audit --omit=dev`, `pip-audit`, ...). Report only high and critical issues in packages the app really uses. Never install an audit tool without asking.

## 4. Check that it runs

If the project has a build or test command (`npm run build`, `npm test`, `pytest`, ...), run it with a time limit and report pass or fail in plain words. Ask before installing dependencies, and skip commands that need secrets, a paid service or a production database.

## 5. Report in plain words

Answer in the user's language, for someone who does not read code. Lead with one line: how many to fix now, before launch, later. Then the three groups:

- **지금 꼭 고칠 것 (fix now):** a real secret in a tracked file or in git history, secret files tracked by git, anyone can read or change other people's data, injection reachable from user input, open database rules, a service-role or admin key in browser code, the main flow crashes or loses data, the build fails.
- **출시 전에 고칠 것 (fix before launch):** raw HTML from user content, CORS open with credentials, debug mode on, high or critical dependency issues, missing checks on uploads or payments, main-flow bugs that do not lose data, failing tests.
- **나중에 해도 되는 것 (later):** code quality, small bugs off the main path, low dependency issues, hints that are fine now but could be tightened.

For each item: a plain title, where it is (`file:line`), what could happen in one sentence ("anyone who finds this key can use your OpenAI account and you pay the bill"), and the fix in one sentence. End with two short lists: what was checked, and what was not (for example: the live server's settings, the hosting dashboard, anything behind a login the scan could not reach).

Rules for the report:

- Never print a secret whole. Use the scan's masked preview.
- Never say the project is "safe" or "secure". Say what this check found, and that it is a first pass that catches common mistakes, not a professional security audit. For an app that takes payments or stores sensitive personal data, recommend one.
- Only report what you confirmed by reading the code. When unsure, put it under "later" and say it needs a look.

## 6. Fix only what the user approves

Offer to fix the "fix now" and "fix before launch" items, listing exactly what would change. Make changes only after a clear yes, then run the scan again and the build or tests if there are any, and say what changed.

- **A leaked key:** deleting it from the code is not enough if it was ever committed or pushed. First tell the user to revoke the key and make a new one on the provider's site (name the page), then move it to an environment variable and add the file to `.gitignore`. Rewriting git history is a separate, risky step: only explain it, and only do it if they ask.
- Do not commit, push or deploy unless the user asks.
