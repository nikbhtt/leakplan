import json
import os
import stat
import subprocess

import pytest

from leakplan.cli import main
from leakplan.demo import FAKE, build
from leakplan.detectors import entropy, mask, scan_line
from leakplan.history import GitError, scan_history
from leakplan.plan import build_plan, to_markdown, write_replacements


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    return build(tmp_path_factory.mktemp("demo"))


@pytest.fixture(scope="module")
def plan(demo):
    return {r["type"]: r for r in build_plan(scan_history(demo))}


def test_detectors_and_placeholders():
    assert [m.detector.id for m in scan_line(f'KEY = "{FAKE["stripe"]}"')] == ["stripe-live-key"]
    assert scan_line("aws_key = AKIAIOSFODNN7EXAMPLE") == []  # AWS documentation example
    assert scan_line("STRIPE_KEY=sk_live_your_key_here_xxxxxxxxxxxx") == []
    assert scan_line('aws_secret_access_key = "' + "a" * 40 + '"') == []  # low entropy
    assert scan_line("postgresql://app:${DB_PASSWORD}@db/x") == []
    assert scan_line("nothing to see here") == []
    assert entropy("aaaa") == 0 and entropy("abcd") == 2


def test_masking_never_shows_the_whole_secret():
    for v in (FAKE["stripe"], FAKE["aws_id"], FAKE["aws_secret"]):
        m = mask(v)
        assert v not in m and len(m) < len(v)
    assert mask(FAKE["pg_url"]) == "postgresql://app:****@db.internal"


def test_priorities_from_head_and_remote_state(plan):
    assert plan["stripe-live-key"]["priority"] == "P1"
    assert plan["aws-access-key-id"]["priority"] == "P2"
    assert plan["aws-secret-key"]["priority"] == "P2"
    assert plan["private-key"]["priority"] == "P3"
    assert plan["db-url-password"]["priority"] == "P3"


def test_grouping_paths_and_commits(plan):
    s = plan["stripe-live-key"]
    assert s["commits"] == 2
    assert s["paths"] == ["app/payments.py", "scripts/refund.py"]
    assert s["in_head"] == ["app/payments.py", "scripts/refund.py"]
    assert s["first_seen"]["date"].startswith("2026-04-11")
    assert s["remote_refs"] == ["origin/main"]


def test_branch_only_secret_is_local(plan):
    k = plan["private-key"]
    assert k["local_refs"] == ["feature/deploy"] and k["remote_refs"] == []
    assert k["in_head"] == []  # main is checked out; the key lives on the feature branch
    assert k["secret"] == "private key block (OPENSSH)"
    assert k["purge"] == ["git filter-repo --invert-paths --path 'deploy/id_ed25519'"]


def test_removed_secret_still_in_history(demo, plan):
    aws = plan["aws-access-key-id"]
    assert aws["in_head"] == []
    assert any("CloudTrail" in step and "2026-03-02" in step for step in aws["rotate"])
    secrets = {s.detector.id: s for s in scan_history(demo)}
    assert secrets["aws-access-key-id"].removed_in  # the removal commit was seen


def test_markdown_and_json_do_not_contain_raw_secrets(demo, tmp_path):
    md, js = tmp_path / "p.md", tmp_path / "p.json"
    assert main([str(demo), "--md", str(md), "--json", str(js), "--fail-on", "none"]) == 0
    text = md.read_text() + js.read_text()
    for v in (FAKE["stripe"], FAKE["aws_id"], FAKE["aws_secret"], FAKE["pg_url"]):
        assert v not in text
    assert "Rotate first, purge second" in text
    assert json.loads(js.read_text())[0]["priority"] == "P1"


def test_replacements_file_is_private_and_complete(demo, tmp_path):
    secrets = scan_history(demo)
    out = tmp_path / "replacements.txt"
    n = write_replacements(secrets, out)
    assert n == 4  # everything except the private key, which is purged by path
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    body = out.read_text()
    assert f"literal:{FAKE['stripe']}==>REMOVED-" in body
    assert "PRIVATE KEY" not in body


def test_fail_on_gate(demo):
    assert main([str(demo), "--json", os.devnull, "--fail-on", "P1"]) == 1
    assert main([str(demo), "--json", os.devnull, "--fail-on", "none"]) == 0


def test_clean_repo_and_errors(tmp_path, capsys):
    repo = tmp_path / "clean"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    assert scan_history(repo) == []  # no commits at all
    assert "No secrets found" in to_markdown([], str(repo))
    assert main([str(repo), "--fail-on", "P3"]) == 0
    assert main([str(tmp_path / "missing")]) == 2
    with pytest.raises(GitError):
        scan_history(tmp_path)


def test_private_key_needs_a_key_body(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t.invalid")
    g = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, env=env)
    g("init", "-q")
    header = FAKE["ssh_header"]
    # mentioned in docs and tables: not a key
    (repo / "README.md").write_text(f"Never commit a `{header}` block.\n\n| {header} | bad |\n")
    g("add", "-A"); g("commit", "-qm", "docs")
    assert scan_history(repo) == []
    (repo / "id_rsa").write_text(f"{header}\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END x-----\n")
    g("add", "-A"); g("commit", "-qm", "key")
    found = scan_history(repo)
    assert [(s.detector.id, s.in_head) for s in found] == [("private-key", ["id_rsa"])]
