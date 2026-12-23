"""Turn found secrets into a prioritised rotation and purge plan."""
from __future__ import annotations

import os
from pathlib import Path

from .history import Secret

ROTATE = {
    "AWS": ["Deactivate the access key in IAM (do not delete yet, so you can see last-used data).",
            "Create a new key for the same principal and update every consumer and secret store.",
            "Check CloudTrail for calls made with the old key since {first_date}.",
            "Delete the old key once nothing uses it."],
    "GitHub": ["Revoke the token under Settings > Developer settings (or the org's token list).",
               "Issue a new token with the narrowest scopes and an expiry date.",
               "Review the account and org audit log for use since {first_date}."],
    "Slack": ["Revoke the token in the Slack app's OAuth settings and reinstall the app if needed.",
              "Check the workspace access logs since {first_date}."],
    "Stripe": ["Roll the key in the Stripe dashboard (Developers > API keys); a rolled key can expire immediately.",
               "Review API request logs since {first_date} for unknown IPs."],
    "Google Cloud": ["Delete or regenerate the API key in APIs & Services > Credentials.",
                     "Add API and application restrictions to the replacement key.",
                     "Check usage metrics for the key since {first_date}."],
    "Anthropic": ["Disable the key in the Anthropic Console and create a new one.",
                  "Check usage for the key since {first_date}."],
    "OpenAI": ["Revoke the key in the OpenAI dashboard and create a new project key.",
               "Check usage for the key since {first_date}."],
    "SendGrid": ["Delete the API key in SendGrid settings and create one with restricted scopes.",
                 "Check email activity since {first_date} for unexpected sends."],
    "Private key": ["Treat the key pair as compromised: generate a new pair.",
                    "Replace the public key everywhere it is trusted (authorized_keys, deploy keys, TLS, signing).",
                    "Revoke any certificate issued for the old key."],
    "Database": ["Change the database user's password (or create a new user and drop the old one).",
                 "Restrict network access to the database and check its logs since {first_date}."],
}


def priority(s: Secret) -> str:
    pushed = bool(s.remote_refs)
    if pushed and s.in_head:
        return "P1"
    if pushed:
        return "P2"
    return "P3"


WHY = {
    "P1": "pushed to a remote and still in the current code",
    "P2": "pushed to a remote; removed from current code but still in history",
    "P3": "only in local refs so far; rotate if the repo was ever shared, and purge before pushing",
}


def build_plan(secrets: list[Secret]) -> list[dict]:
    rows = []
    for s in secrets:
        p = priority(s)
        first = s.first
        purge = ([f"git filter-repo --invert-paths --path '{path}'" for path in
                  sorted({o.path for o in s.occurrences})]
                 if s.detector.provider == "Private key"
                 else ["git filter-repo --replace-text replacements.txt"])
        rows.append({
            "fingerprint": s.fingerprint,
            "priority": p,
            "why": WHY[p],
            "type": s.detector.id,
            "provider": s.detector.provider,
            "secret": s.masked,
            "first_seen": {"commit": first.commit[:10], "date": first.date, "author": first.author,
                           "path": first.path},
            "last_added": {"commit": s.last.commit[:10], "date": s.last.date},
            "commits": len({o.commit for o in s.occurrences}),
            "paths": sorted({o.path for o in s.occurrences}),
            "in_head": sorted(set(s.in_head)),
            "local_refs": s.refs,
            "remote_refs": s.remote_refs,
            "rotate": [step.format(first_date=first.date[:10]) for step in ROTATE[s.detector.provider]],
            "purge": purge,
        })
    order = {"P1": 0, "P2": 1, "P3": 2}
    return sorted(rows, key=lambda r: (order[r["priority"]], r["first_seen"]["date"]))


def write_replacements(secrets: list[Secret], path: str | Path) -> int:
    """git filter-repo --replace-text file. Contains the raw secrets: written 0600."""
    lines = [f"literal:{s.value}==>REMOVED-{s.fingerprint}" for s in secrets
             if s.detector.provider != "Private key"]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))
    os.chmod(path, 0o600)
    return len(lines)


def to_markdown(plan: list[dict], repo: str) -> str:
    counts = {p: sum(1 for r in plan if r["priority"] == p) for p in ("P1", "P2", "P3")}
    out = [f"# Secret rotation plan for {repo}", "",
           f"{len(plan)} distinct secrets in history: P1 {counts['P1']}, P2 {counts['P2']}, P3 {counts['P3']}.",
           "", "**Rotate first, purge second.** Rewriting history does not un-leak a secret that was "
           "already pushed: clones, forks, CI caches and pull-request refs may still hold it.", ""]
    if not plan:
        return "\n".join(out[:3]) + "\nNo secrets found.\n"
    out += ["| Priority | Type | Secret | First seen | Commits | In HEAD | Remote refs |",
            "|---|---|---|---|---:|---|---|"]
    for r in plan:
        fs = r["first_seen"]
        out.append(f"| {r['priority']} | {r['type']} | `{r['secret']}` | {fs['date'][:10]} {fs['commit'][:7]} "
                   f"({fs['path']}) | {r['commits']} | {', '.join(r['in_head']) or 'no'} | "
                   f"{', '.join(r['remote_refs']) or 'none'} |")
    for r in plan:
        out += ["", f"## {r['priority']}: {r['provider']} {r['type']} `{r['secret']}`", "",
                f"Why {r['priority']}: {r['why']}.", "", "Rotate:"]
        out += [f"{i}. {s}" for i, s in enumerate(r["rotate"], 1)]
        if r["in_head"]:
            out += ["", "Remove from current code: move it to a secret manager or environment variable in "
                    + ", ".join(f"`{p}`" for p in r["in_head"]) + "."]
        out += ["", "Purge from history (after rotation):", ""] + [f"    {c}" for c in r["purge"]]
    out += ["", "## After purging", "",
            "1. Force-push every rewritten branch and tag (`git push --force --all && git push --force --tags`).",
            "2. Ask everyone to re-clone; old clones still contain the secrets.",
            "3. On GitHub, ask support to clear cached views and pull-request refs if the secret was public.",
            "4. Add a pre-commit secret scan so it does not happen again."]
    return "\n".join(out) + "\n"
