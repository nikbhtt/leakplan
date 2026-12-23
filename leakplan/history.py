"""Walk every commit reachable from any ref and collect secrets in added lines."""
from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .detectors import KEY_BODY, PRIVATE_KEY, Detector, Match, mask, private_key_header, scan_line

SEP = "\x1f"
MARK = "@@leakplan-commit@@ "


class GitError(RuntimeError):
    pass


def git(repo: str | Path, *args: str, input: str | None = None, ok=(0,)) -> str:
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                       input=input, encoding="utf-8", errors="replace")
    if p.returncode not in ok:
        raise GitError(f"git {' '.join(args[:2])} failed: {p.stderr.strip()}")
    return p.stdout


@dataclass
class Occurrence:
    commit: str
    date: str
    author: str
    path: str


@dataclass
class Secret:
    fingerprint: str
    detector: Detector
    masked: str
    value: str = field(repr=False)
    occurrences: list[Occurrence] = field(default_factory=list)
    removed_in: list[str] = field(default_factory=list)
    in_head: list[str] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)
    remote_refs: list[str] = field(default_factory=list)

    @property
    def first(self) -> Occurrence:
        return min(self.occurrences, key=lambda o: o.date)

    @property
    def last(self) -> Occurrence:
        return max(self.occurrences, key=lambda o: o.date)


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def scan_history(repo: str | Path, include_removed_lines: bool = False) -> list[Secret]:
    if not (Path(repo) / ".git").exists() and git(repo, "rev-parse", "--is-bare-repository").strip() != "true":
        raise GitError(f"{repo} is not a git repository")
    log = git(repo, "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff",
              "--full-index", f"--format={MARK}%H{SEP}%aI{SEP}%an")
    secrets: dict[str, Secret] = {}
    commit = date = author = path = ""
    pending: tuple[str, str] | None = None  # (sign, header) waiting for a key body line
    for line in log.split("\n"):
        if line.startswith(MARK):
            commit, date, author = line[len(MARK):].split(SEP)
            path = ""
            continue
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else line[4:]
            continue
        if line.startswith("--- ") or line.startswith("diff --git") or line.startswith("@@"):
            continue
        added = line.startswith("+")
        removed = line.startswith("-")
        if not (added or removed):
            pending = None
            continue
        matches = scan_line(line[1:])
        if pending and pending[0] == line[0] and KEY_BODY.match(line[1:]):
            matches.append(Match(PRIVATE_KEY, pending[1]))
        header = private_key_header(line[1:])
        pending = (line[0], header) if header else None
        for m in matches:
            # every private key shares the same header line, so key them by file
            fp = fingerprint(m.value + ("|" + path if m.detector.id == "private-key" else ""))
            s = secrets.setdefault(fp, Secret(fp, m.detector, mask(m.value), m.value))
            if added:
                s.occurrences.append(Occurrence(commit, date, author, path))
            elif commit not in s.removed_in:
                s.removed_in.append(commit)
    found = [s for s in secrets.values() if s.occurrences]
    _locate(repo, found)
    return sorted(found, key=lambda s: s.first.date)


def _locate(repo, found: list[Secret]) -> None:
    if not found:
        return
    has_head = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "-q", "HEAD"],
                              capture_output=True).returncode == 0
    if has_head:
        # pass values through a 0600 temp file, never on the command line
        fd, tmp = tempfile.mkstemp(prefix="leakplan-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(s.value for s in found) + "\n")
            out = git(repo, "grep", "-I", "-l", "-F", "-f", tmp, "HEAD", ok=(0, 1))
            files = [ln.split(":", 1)[1] for ln in out.splitlines() if ":" in ln]
            for f in files:
                text = git(repo, "show", f"HEAD:{f}")
                for s in found:
                    if s.value not in text:
                        continue
                    if s.detector.id == "private-key" and f not in {o.path for o in s.occurrences}:
                        continue
                    s.in_head.append(f)
        finally:
            os.unlink(tmp)
    for s in found:
        heads, remotes = set(), set()
        for sha in {o.commit for o in s.occurrences}:
            for r in git(repo, "for-each-ref", "--contains", sha, "--format=%(refname)").splitlines():
                r = r.strip()
                if r.startswith("refs/heads/"):
                    heads.add(r[len("refs/heads/"):])
                elif r.startswith("refs/tags/"):
                    heads.add("tag:" + r[len("refs/tags/"):])
                elif r.startswith("refs/remotes/") and not r.endswith("/HEAD"):
                    remotes.add(r[len("refs/remotes/"):])
        s.refs, s.remote_refs = sorted(heads), sorted(remotes)
