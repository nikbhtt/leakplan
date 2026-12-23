"""Build a throwaway demo repository with fake secrets (for the README example and tests).

The fake values are assembled at runtime so this source file itself does not
contain anything that looks like a real credential.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

FAKE = {
    "aws_id": "AK" + "IA" + "Q7XK2M9PLR4TZW3N",
    "aws_secret": "k9Xq2" + "Lm7Pz/" + "Rt4Vb8Nw1Yc6Hs3Jd5Fg0Ka" + "Qe7Uix",
    "stripe": "sk" + "_live_" + "51Nf3kQ2xLmP8vR4tZ7wY9bC",
    "pg_url": "postgres" + "ql://app:" + "Vq8mZ2rT5w" + "@db.internal:5432/orders",
    "ssh_header": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
}


def _run(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="Demo Dev", GIT_AUTHOR_EMAIL="dev@example.invalid",
               GIT_COMMITTER_NAME="Demo Dev", GIT_COMMITTER_EMAIL="dev@example.invalid")
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, env=env)


def _commit(repo: Path, files: dict[str, str | None], msg: str, date: str):
    for name, text in files.items():
        p = repo / name
        if text is None:
            _run(repo, "rm", "-q", name)
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        _run(repo, "add", name)
    os.environ["GIT_AUTHOR_DATE"] = os.environ["GIT_COMMITTER_DATE"] = date
    try:
        _run(repo, "commit", "-q", "-m", msg)
    finally:
        os.environ.pop("GIT_AUTHOR_DATE"); os.environ.pop("GIT_COMMITTER_DATE")


def build(root: str | Path) -> Path:
    root = Path(root)
    repo, origin = root / "shop-api", root / "origin.git"
    repo.mkdir(parents=True)
    _run(root, "init", "-q", "--bare", str(origin))
    _run(repo, "init", "-q", "-b", "main")
    _run(repo, "remote", "add", "origin", str(origin))
    f = FAKE
    _commit(repo, {"app/config.py": f'AWS_ACCESS_KEY_ID = "{f["aws_id"]}"\n'
                                    f'aws_secret_access_key = "{f["aws_secret"]}"\nREGION = "ap-south-1"\n'},
            "initial config", "2026-03-02T10:00:00+05:30")
    _commit(repo, {"app/payments.py": f'STRIPE_KEY = "{f["stripe"]}"\n'},
            "add payments", "2026-04-11T12:00:00+05:30")
    _commit(repo, {"app/config.py": 'import os\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\nREGION = "ap-south-1"\n',
                   "docs/setup.md": "Example: AKIAIOSFODNN7EXAMPLE and STRIPE_KEY=sk_live_your_key_here\n"},
            "move AWS key to env", "2026-05-20T09:30:00+05:30")
    _commit(repo, {"scripts/refund.py": f'stripe_key = "{f["stripe"]}"  # TODO remove\n'},
            "refund script", "2026-06-01T18:00:00+05:30")
    _run(repo, "push", "-q", "origin", "main")
    _run(repo, "checkout", "-q", "-b", "feature/deploy")
    _commit(repo, {"deploy/id_ed25519": f["ssh_header"] + "\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH PRIVATE KEY-----\n",
                   "deploy/env.sh": f'export DATABASE_URL="{f["pg_url"]}"\n'},
            "deploy scripts", "2026-07-15T11:00:00+05:30")
    _run(repo, "checkout", "-q", "main")
    return repo
