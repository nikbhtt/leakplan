# leakplan

[![CI](https://github.com/nikbhtt/leakplan/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/leakplan/actions/workflows/ci.yml)

You found an API key in your repo. Now what? leakplan answers the questions that come next:

- Where else does this key appear?
- Since when, and who committed it?
- Is it still in the current code?
- Did it ever reach a remote?
- What exactly do I rotate first, and how do I get it out of history?

It scans **every commit on every branch and tag** of your own repository. It groups each secret across files and commits, and then writes a prioritised rotation and purge plan.

## What it does

- **Full history scan.** Runs `git log --all -p` and checks the added lines in every commit, plus the removals.
- **Specific detectors**, so the noise stays low:
  - AWS access key ids and secret keys;
  - GitHub classic and fine-grained tokens;
  - Slack and Stripe live keys;
  - Google API keys, Anthropic and OpenAI keys, SendGrid keys;
  - private key blocks. A key needs a header line followed by key material, so a header mentioned in docs isn't flagged;
  - database URLs with passwords.

  Published examples such as `AKIAIOSFODNN7EXAMPLE` are skipped, and so are placeholders (`your_key`, `${VAR}`, `changeme`) and low-entropy values.
- **Grouping by fingerprint.** One row per secret, with:
  - first-seen commit, date, author and path;
  - how many commits added it, and every path;
  - whether it is still in `HEAD`;
  - which local branches and tags, and which **remote-tracking refs**, contain it.
- **Priorities:**
  - **P1:** pushed and still in the current code.
  - **P2:** pushed but since removed. It is still leaked through history and old clones.
  - **P3:** only in local refs. Rotate it if the repo was ever shared, and purge it before pushing.
- **A rotation checklist per provider,** for example "deactivate in IAM, check CloudTrail since 2026-03-02". The date is the secret's first commit, which is the window you need to review.
- **Purge commands:**
  - `git filter-repo --replace-text` for tokens;
  - `--invert-paths --path` for private key files, because a key body can't be matched by one line;
  - force-push and re-clone steps.

  **Rotate first, purge second.** Rewriting history doesn't un-leak anything that was already pushed.
- **Safe output.** Reports only show masked values: `sk_liv…Y9bC`, or `postgresql://app:****@host`. Raw values are written only to the `--write-replacements` file, which is created with mode 0600. Values are passed to `git grep` through a 0600 temp file, never on the command line.

There are no runtime dependencies beyond Python 3.10+ and git.

## Use

```bash
pip install -e .
leakplan path/to/your/repo --md plan.md --json plan.json
leakplan path/to/your/repo --write-replacements /secure/place/replacements.txt
git filter-repo --replace-text /secure/place/replacements.txt   # after rotating
```

Exit code `1` means a secret at or above `--fail-on` was found (default `P2`). Use `--fail-on none` to only report. Exit code `2` means the path isn't a git repository.

Run `git fetch --all` first, so the remote-tracking refs are current. "Pushed" is judged from those refs.

## Example

`examples/make_demo.sh` builds a throwaway repository with **fake** secrets:
- an AWS key that was later moved to an environment variable;
- a Stripe key copied into two files;
- a private key and a database URL on an unpushed feature branch.

It then writes [examples/plan.md](examples/plan.md):

| Priority | Type | Secret | First seen | Commits | In HEAD | Remote refs |
|---|---|---|---|---:|---|---|
| P1 | stripe-live-key | `sk_liv…Y9bC` | 2026-04-11 (app/payments.py) | 2 | app/payments.py, scripts/refund.py | origin/main |
| P2 | aws-access-key-id | `AKIAQ7…ZW3N` | 2026-03-02 (app/config.py) | 1 | no | origin/main |
| P2 | aws-secret-key | `k9Xq2L…7Uix` | 2026-03-02 (app/config.py) | 1 | no | origin/main |
| P3 | db-url-password | `postgresql://app:****@db.internal` | 2026-07-15 (deploy/env.sh) | 1 | no | none |
| P3 | private-key | `private key block (OPENSSH)` | 2026-07-15 (deploy/id_ed25519) | 1 | no | none |

The fake values are assembled at runtime in `leakplan/demo.py`, so this repository contains no string that looks like a live credential. CI also runs `leakplan .` on this repo's own history and requires it to be clean.

## Scope

leakplan is for repositories you own or are responsible for. It reads history; it never contacts providers to test whether a key works. A secret that is base64-encoded, split across lines or encrypted won't be found. Pair leakplan with a pre-commit scanner so new secrets don't land at all.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The tests build a real git repository with a bare "origin" remote. They cover:
- detectors and placeholder skipping;
- masking;
- the P1, P2 and P3 logic;
- grouping across files and commits;
- secrets that exist only on a branch, and secrets that were removed;
- that reports never contain raw values;
- the 0600 replacements file;
- the exit code gate and the error cases.

MIT licensed.
