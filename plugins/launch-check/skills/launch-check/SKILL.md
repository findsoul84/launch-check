---
name: launch-check
description: Pre-launch check of a whole web or app project before it goes live - finds bugs, leaked secrets (API keys, .env files in git), common security holes and vulnerable dependencies across the entire project (not only the last change), then explains everything in plain words, sorted into fix now / fix before launch / later, and fixes only what the user approves. Use when the user has finished (or nearly finished) a site, app or service and asks to check it before launch, deploy, publish or sharing, asks whether their code has errors or is secure, wants a code review and a security review together, or types /launch-check. Also for "출시 전 점검", "배포 전에 확인", "오류 없는지 봐줘", "보안 괜찮아?", "코드 점검", "다 만들었는데 확인해줘".
---

# Launch check

One pass over the whole project that a non-developer can act on: is anything broken, is anything secret exposed, is anything easy to attack. The built-in `/code-review` and `/security-review` look at changes (a diff), not a whole finished project, so this skill decides what to read, checks secrets, tests and dependencies itself, and says plainly how much it covered.

Everything stays on this machine. Never paste code, file contents or secrets into a web search or any outside service. Network use is limited to: `git fetch` from the project's own remote, a dependency audit (it sends package names and versions to the registry), and read-only requests to the user's own live site. Say so before each.

The script is `scripts/scan.py` in this skill's base directory (Python 3.8+, no packages).

## 1. Find the code that is live, and scan it

Work in the project the user means: the current folder unless they name another. Confirm it is a project (code files, a `package.json`, `pyproject.toml`, ...). If the folder is the home folder or holds many unrelated projects, ask which one.

```bash
python3 "<this skill's base directory>/scripts/scan.py" "<project folder>" --fetch
```

Read "Is this the live code?" first:

- **Behind the remote branch:** the folder is not what is deployed. If a listed worktree is "same as" the remote branch, scan and review that worktree instead. If none is, ask the user before updating anything; never `git pull`, switch branches or reset in their folder on your own. For reading only, a temporary copy works: `git worktree add --detach <scratchpad>/live origin/main`, then `git worktree remove` it at the end.
- **Someone may be working here now** (a commit in the last hour, or uncommitted files changed in the last 30 minutes): another session or person is editing. Change nothing while checking, and in step 7 offer handoff instructions instead of editing.
- **Deploy settings found:** a push may deploy automatically. Remember it for step 7.

Then the four lists: secrets written in files, secret files (tracked, about to be added, or still in git history), dependency manifests with their audit command (a workspace shares the root lockfile), tests that may skip themselves, and code hints. `--json` gives the same as JSON.

Hints are pattern matches, not findings. Read every hint in its file before it goes in the report, and drop the false ones (an `innerHTML` that only sets a fixed icon, a query built from constants). A secret marked "test file" is usually a fake value; confirm, then leave it out. Files the project copied in from a library or design kit (`vendor/`, a design-kit `assets/` folder, minified bundles) are third-party: mention them once at most, never as the user's bug.

## 2. Review the code, riskiest parts first

List the project's areas from the folder layout and entry points, in this order: login and accounts, permissions and admin, payments, uploads, anything that writes or deletes data, then the main user flows, then the rest. Read the first group in full yourself: every route or handler and the checks in front of it. For a large project, give later areas to the built-in `code-review` skill with a narrow folder as its target (for example args `medium <project>/src/server`), or to subagents with an explicit file list. Use the max or ultra level only if the user asks for it.

`code-review` reviews a diff: when it reports reviewing commits or a branch range rather than the folder, treat it as a review of those changes, not of the area. Keep a coverage list as you go: read in full, sampled, not read. It goes in the report. If the project has uncommitted changes or an unmerged branch, also invoke `security-review` for those changes.

Look for crashes, wrong logic, unhandled errors and data that can be lost. Check every finding a review hands you against the code before it goes in the report.

## 3. Check security across the whole project

Go through each item for the parts this project has; skip what does not apply.

- **Secrets:** every secret from the scan. Is the file tracked? Is there a remote (it may already be public)? Keys used in browser code are public by design only if the provider says so (a Firebase web config, a Supabase anon key, a Stripe publishable key); anything secret, service-role or admin is not.
- **Login and permissions:** can a user read or change another user's data by changing an id in a URL or request? Are admin pages and API routes checked on the server, not only hidden in the interface? Can someone sign up with another person's email and gain anything (admin rights, a later account takeover)?
- **Limits and lockouts:** login, signup and reset limits. Can a stranger lock a real user out (a per-account block that also stops the correct password), or lock everyone out (a server-wide limit that returns errors)? Is the client address read from headers anyone can fake (`X-Forwarded-For`, `CF-Connecting-IP`) when the site can be reached without the proxy?
- **Hide and delete:** when something is hidden, deleted or unpublished, is it really gone? Check direct URLs, file and image routes, and cache headers (`immutable`, long `max-age`) that keep the old copy in browsers and CDNs.
- **Input:** user input reaching SQL, shell commands, `eval`, raw HTML, file paths or redirects without checks.
- **Database rules:** Firebase or Supabase rules that let anyone read or write; Supabase tables without row level security.
- **Configuration:** debug mode in production, CORS open to every site with credentials, HTTPS checks turned off, error pages that show stack traces.
- **Uploads and payments:** file type and size limits; prices and amounts taken from the server, never from the browser.
- **Dependencies:** tell the user the audit command sends package names to the registry, then run it if the tool is installed (`npm audit --omit=dev`, `pip-audit`, ...). Report only high and critical issues in packages the app really uses. Never install an audit tool without asking.

## 4. Check that it runs

If the project has a build or test command (`npm run build`, `npm test`, `pytest`, ...), run it with a time limit and report pass or fail in plain words. Ask before installing dependencies, and skip commands that need secrets, a paid service or a production database.

Tests often skip themselves without a database or key, and a run that skipped them still says "pass". For each file in "Tests that may skip themselves", find out whether it ran (count the tests in the output). If it needs a database, look for a local one whose name says test (`psql -lqt`), read the test setup to confirm it touches only that database (test setups often drop tables), and run it with that. Never point tests at a production or development database. Report how many tests ran and which were skipped, and why.

## 5. Look at the live site (read-only)

If the project has a live address (README, deploy settings, the user), make a few read-only requests after telling the user: the home page and main pages load, an API route that needs login returns 401 without one, security headers are present, public settings endpoints (which login methods are on, is password reset on) match what the code assumes. If a hosting tool is connected (for example a deploy MCP), read the app's status: the running version, whether the latest deploy and build passed, domains and whether each goes through the proxy.

No logins, no form posts that create or change data, no repeated or heavy requests, nothing that tests an attack. What the live site shows can confirm or cancel a code finding (an admin rule that depends on a setting), so check before reporting.

## 6. Report in plain words

Answer in the user's language, for someone who does not read code. Lead with one line: how many to fix now, before launch, later. Then the three groups:

- **지금 꼭 고칠 것 (fix now):** a real secret in a tracked file or in git history, secret files tracked by git, anyone can read or change other people's data, injection reachable from user input, open database rules, a service-role or admin key in browser code, the main flow crashes or loses data, the build fails.
- **출시 전에 고칠 것 (fix before launch):** raw HTML from user content, CORS open with credentials, debug mode on, high or critical dependency issues, missing checks on uploads or payments, anyone can lock users out, hidden or deleted content still served, main-flow bugs that do not lose data, failing tests.
- **나중에 해도 되는 것 (later):** code quality, small bugs off the main path, low dependency issues, hints that are fine now but could be tightened.

For each item: a plain title, where it is (`file:line`), what could happen in one sentence ("anyone who finds this key can use your OpenAI account and you pay the bill"), and the fix in one sentence. End with two short lists: what was checked (including the coverage list from step 2 and the test counts from step 4), and what was not (areas sampled or not read, the hosting dashboard, anything behind a login).

Rules for the report:

- Never print a secret whole. Use the scan's masked preview.
- Never say the project is "safe" or "secure". Say what this check found, and that it is a first pass that catches common mistakes, not a professional security audit. For an app that takes payments or stores sensitive personal data, recommend one.
- Only report what you confirmed by reading the code. When unsure, put it under "later" and say it needs a look.

## 7. Fix only what the user approves

Offer to fix the "fix now" and "fix before launch" items, listing exactly what would change.

- **Someone else is working in the project** (step 1): recommend handing the fixes to that session instead, so two editors do not overwrite each other. Offer a paste-ready instruction in the user's language: for each item the file and line, what is wrong, what to change, the tests to add and the commands to run (with the test database from step 4), and "commit and deploy only when I say". List separately what only the user can do (a dashboard setting, revoking a key).
- **Otherwise,** make changes only after a clear yes, then run the scan again and the build or tests, and say what changed.
- **A leaked key:** deleting it from the code is not enough if it was ever committed or pushed. First tell the user to revoke the key and make a new one on the provider's site (name the page), then move it to an environment variable and add the file to `.gitignore`. Rewriting git history is a separate, risky step: only explain it, and only do it if they ask.
- Do not commit, push or deploy unless the user asks. If the scan found deploy settings, say before pushing that a push may go live right away.
