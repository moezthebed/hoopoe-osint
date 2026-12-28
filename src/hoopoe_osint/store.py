"""Case storage: evidence files plus an append-only log in which every entry seals the one before it.

Changing, removing or reordering anything afterwards breaks the chain, and `verify` says where.
What this proves: the files are the ones the log describes. What it does not prove: that a source
told the truth, or when the work was done. Keep the seal somewhere else if you need to show that.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import threading

from . import scope

START = "0" * 64


class StoreError(Exception):
    """The case folder is missing, damaged or unsafe to use."""


def home() -> Path:
    return Path(os.environ.get("HOOPOE_HOME") or Path.home() / "hoopoe-cases").expanduser().resolve()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def write_private(path: Path, data: bytes, *, replace: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = path.with_name(path.name + ".new") if replace else path
    if replace:
        target.unlink(missing_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    if replace:
        os.replace(target, path)


class Case:
    def __init__(self, folder: Path, *, allow_expired: bool = False):
        self.folder = Path(folder)
        self.data = scope.load_case(self.folder / "case.json", allow_expired=allow_expired)
        self._lock = threading.Lock()
        entries, problems = read_log(self.folder)
        if problems:
            raise StoreError(f"the case log is damaged: {problems[0]}. Run: hoopoe verify {self.folder.name}")
        self.entries = entries
        if not entries or entries[0].get("case_sha256") != sha256((self.folder / "case.json").read_bytes()):
            raise StoreError("the case file was changed after the case was opened; make a new case instead")

    @classmethod
    def create(cls, data: dict, root: Path | None = None) -> "Case":
        folder = (root or home()) / data["case_id"]
        if folder.exists():
            raise StoreError(f"a case called {data['case_id']} already exists")
        raw = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        write_private(folder / "case.json", raw)
        write_private(folder / "log.jsonl", _entry_line(START, 1, "case", {"case_sha256": sha256(raw)}, data["created_at"]))
        return cls(folder, allow_expired=True)

    @property
    def seal(self) -> str:
        return self.entries[-1]["hash"]

    def log(self, kind: str, fields: dict, at: str | None = None) -> dict:
        with self._lock:
            line = _entry_line(self.seal, len(self.entries) + 1, kind, fields, at or scope.stamp())
            with open(self.folder / "log.jsonl", "ab") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            entry = json.loads(line)
            self.entries.append(entry)
            return entry

    def save_evidence(self, source: str, label: str, body: bytes, **fields) -> str:
        """Write one source answer to its own file and record it. Returns the evidence number."""
        with self._lock:
            number = 1 + max((int(e["evidence"][1:]) for e in self.entries if e["type"] == "evidence"), default=0)
            while True:
                evidence = f"E{number:04d}"
                name = f"{evidence}-{re.sub(r'[^a-z0-9-]', '-', source.lower())}-{re.sub(r'[^A-Za-z0-9]', '', label)}.txt"
                if not any((self.folder / "evidence").glob(f"{evidence}-*")):
                    break
                number += 1
            write_private(self.folder / "evidence" / name, body)
        self.log("evidence", {"evidence": evidence, "file": name, "source": source, "label": label,
                              "bytes": len(body), "sha256": sha256(body), **fields})
        return evidence


def _entry_line(previous: str, number: int, kind: str, fields: dict, at: str) -> bytes:
    entry = {**fields, "n": number, "type": kind, "at": at, "prev": previous}
    entry["hash"] = sha256(canonical_json(entry))
    return canonical_json(entry) + b"\n"


def read_log(folder: Path) -> tuple[list[dict], list[str]]:
    try:
        lines = (folder / "log.jsonl").read_bytes().splitlines()
    except OSError:
        return [], ["log.jsonl is missing"]
    entries, previous = [], START
    for number, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
            claimed = entry.pop("hash")
        except (ValueError, KeyError, AttributeError, TypeError):
            return entries, [f"entry {number} cannot be read"]
        if entry.get("n") != number or entry.get("prev") != previous or sha256(canonical_json(entry)) != claimed:
            return entries, [f"entry {number} was changed, removed or moved"]
        previous = entry["hash"] = claimed
        entries.append(entry)
    return entries, []


def verify(folder: Path, seal: str | None = None) -> dict:
    """Recompute everything. Needs only the case folder: no network, no key, no trust in this machine."""
    folder = Path(folder)
    entries, problems = read_log(folder)
    checked = 0
    try:
        if entries and sha256((folder / "case.json").read_bytes()) != entries[0].get("case_sha256"):
            problems.append("case.json does not match the log")
    except OSError:
        problems.append("case.json is missing")
    known = {"evidence": set(), "reports": {}}
    for entry in entries:
        if entry["type"] == "evidence":
            known["evidence"].add(entry["file"])
            path = folder / "evidence" / entry["file"]
            if Path(entry["file"]).name != entry["file"] or not path.is_file():
                problems.append(f"{entry['evidence']} is missing")
            elif sha256(path.read_bytes()) != entry["sha256"]:
                problems.append(f"{entry['evidence']} was changed")
            else:
                checked += 1
        elif entry["type"] == "report":
            known["reports"] = entry["files"]       # later reports replace earlier ones
    if (folder / "evidence").is_dir():
        problems += [f"evidence/{p.name} is not in the log" for p in sorted((folder / "evidence").iterdir())
                     if p.name not in known["evidence"]]
    for name, digest in known["reports"].items():
        path = folder / name
        if Path(name).name != name or not path.is_file():
            problems.append(f"{name} is missing")
        elif sha256(path.read_bytes()) != digest:
            problems.append(f"{name} was changed after it was written")
    if seal and not any(e["hash"] == seal.lower() for e in entries):
        problems.append("the seal you gave is not in this log, so entries were removed or this is another case")
    return {"ok": not problems, "entries": len(entries), "evidence_checked": checked,
            "reports_checked": len(known["reports"]), "seal": entries[-1]["hash"] if entries else None,
            "seal_matched": not any("seal you gave" in p for p in problems) if seal else None, "problems": problems}


def find(name: str, root: Path | None = None) -> Path:
    """A case by folder name, by path, or 'last'."""
    root = root or home()
    if name == "last":
        cases = list_cases(root)
        if not cases:
            raise StoreError(f"there are no cases in {root} yet")
        return cases[-1]
    direct = Path(name)
    for folder in (root / name if direct.name == name else direct, direct):
        if (folder / "case.json").is_file():
            return folder
    raise StoreError(f"no case called {name}. Run: hoopoe cases")


def list_cases(root: Path | None = None) -> list[Path]:
    root = root or home()
    found = [p for p in root.iterdir() if (p / "case.json").is_file()] if root.is_dir() else []
    return sorted(found, key=lambda p: (p / "case.json").stat().st_mtime)


def delete(folder: Path) -> None:
    """Remove one case folder, only if it holds nothing but case files."""
    allowed = {"case.json", "log.jsonl", "evidence", "report.html", "report.md", "report.json", "report.stix.json", "observations.csv"}
    strangers = [p.name for p in folder.iterdir() if p.name not in allowed]
    if strangers or folder.is_symlink():
        raise StoreError("the folder holds other files, so nothing was deleted: " + ", ".join(strangers[:5]))
    shutil.rmtree(folder)
