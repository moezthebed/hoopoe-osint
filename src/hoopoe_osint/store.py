"""Case storage: evidence files plus an append-only log in which every entry seals the one before it.

Changing, removing or reordering anything afterwards breaks the chain, and `verify` says where.
What this proves: the files are the ones the log describes. What it does not prove: that a source
told the truth, or when the work was done. Anyone who can write to the folder can also write a new log,
so keep the seal Hoopoe prints somewhere else if you need to show that nothing was replaced.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import threading
import time

from . import scope

START = "0" * 64
LOCK_WAIT = 30.0        # seconds to wait for another Hoopoe program that is writing to the same case
_FAR = 0x7FFFFFF0       # the byte that stands for the lock: far past the end, so nobody is kept from reading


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


if sys.platform == "win32":
    import msvcrt

    def _grab(fd: int) -> bool:
        os.lseek(fd, _FAR, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def _release(fd: int) -> None:
        os.lseek(fd, _FAR, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _grab(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        return True

    def _release(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def _only_writer(log: Path) -> Iterator[io.FileIO]:
    """Hold the log for one writer. A second program or thread waits its turn."""
    try:
        handle = io.FileIO(log, "r+")
    except OSError as exc:
        raise StoreError(f"the case log cannot be written ({type(exc).__name__})") from None
    with handle:
        deadline = time.monotonic() + LOCK_WAIT
        while not _grab(handle.fileno()):
            if time.monotonic() > deadline:
                raise StoreError("another Hoopoe program is still writing to this case; try again when it has finished")
            time.sleep(0.02)
        try:
            yield handle
        finally:
            _release(handle.fileno())


class Case:
    def __init__(self, folder: Path, *, allow_expired: bool = False):
        self.folder = Path(folder)
        self.data = scope.load_case(self.folder / "case.json", allow_expired=allow_expired)
        self._lock = threading.Lock()
        for wait in (0.1, 0.4, 0):      # another program may be halfway through writing a line
            entries, problems, self._size = _read(self.folder)
            if not problems or not wait:
                break
            time.sleep(wait)
        if problems:
            raise StoreError(f"the case log is damaged: {problems[0]}. Run: hoopoe verify {self.folder.name}")
        self.entries = entries
        if not entries or entries[0].get("case_sha256") != sha256((self.folder / "case.json").read_bytes()):
            raise StoreError("the case file was changed after the case was opened; make a new case instead")

    @classmethod
    def create(cls, data: dict, root: Path | None = None) -> Case:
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

    @contextlib.contextmanager
    def _writing(self) -> Iterator[io.FileIO]:
        """Take the lock, then read what another program added, so the next entry follows the real last one."""
        with self._lock, _only_writer(self.folder / "log.jsonl") as handle:
            size = handle.seek(0, os.SEEK_END)
            if size != self._size:
                handle.seek(self._size)
                added, problems = _parse(handle.read(), self.seal, len(self.entries)) if size > self._size else ([], ["entries were removed"])
                if problems:
                    raise StoreError(f"the case log was damaged while it was open: {problems[0]}. Run: hoopoe verify {self.folder.name}")
                self.entries += added
                self._size = size
            yield handle

    def _append(self, handle: io.FileIO, kind: str, fields: dict, at: str | None = None) -> dict:
        line = _entry_line(self.seal, len(self.entries) + 1, kind, fields, at or scope.stamp())
        handle.seek(0, os.SEEK_END)
        handle.write(line)
        os.fsync(handle.fileno())
        self._size += len(line)
        self.entries.append(json.loads(line))
        return self.entries[-1]

    def log(self, kind: str, fields: dict | Callable[[list[dict]], dict], at: str | None = None) -> dict:
        """Add one entry. `fields` can be a function of the entries so far, for numbers that must not be used twice."""
        with self._writing() as handle:
            return self._append(handle, kind, fields(self.entries) if callable(fields) else fields, at)

    def save_report(self, files: dict[str, bytes], fields: dict) -> dict:
        """Write the report files and record their hashes as one step."""
        with self._writing() as handle:
            for name, body in files.items():
                write_private(self.folder / name, body, replace=True)
            return self._append(handle, "report", {**fields, "files": {name: sha256(body) for name, body in files.items()}})

    def save_evidence(self, source: str, label: str, body: bytes, **fields) -> str:
        """Write one source answer to its own file and record it. Returns the evidence number."""
        with self._writing() as handle:
            number = 1 + max((int(e["evidence"][1:]) for e in self.entries if e["type"] == "evidence"), default=0)
            while True:
                evidence = f"E{number:04d}"
                name = f"{evidence}-{re.sub(r'[^a-z0-9-]', '-', source.lower())}-{re.sub(r'[^A-Za-z0-9]', '', label)}.txt"
                if not any((self.folder / "evidence").glob(f"{evidence}-*")):
                    break
                number += 1
            write_private(self.folder / "evidence" / name, body)
            self._append(handle, "evidence", {"evidence": evidence, "file": name, "source": source, "label": label,
                                              "bytes": len(body), "sha256": sha256(body), **fields})
        return evidence


def _entry_line(previous: str, number: int, kind: str, fields: dict, at: str) -> bytes:
    entry = {**fields, "n": number, "type": kind, "at": at, "prev": previous}
    entry["hash"] = sha256(canonical_json(entry))
    return canonical_json(entry) + b"\n"


def read_log(folder: Path) -> tuple[list[dict], list[str]]:
    return _read(folder)[:2]


def _read(folder: Path) -> tuple[list[dict], list[str], int]:
    try:
        raw = (folder / "log.jsonl").read_bytes()
    except OSError:
        return [], ["log.jsonl is missing"], 0
    return *_parse(raw), len(raw)


def _parse(raw: bytes, previous: str = START, count: int = 0) -> tuple[list[dict], list[str]]:
    """Check each line against the one before it. `previous` and `count` describe the entries already read."""
    entries: list[dict] = []
    for number, line in enumerate(raw.splitlines(), count + 1):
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
    saved: set[str] = set()
    reports: dict[str, str] = {}
    written = 0
    for entry in entries:
        if entry["type"] == "evidence":
            saved.add(entry["file"])
            path = folder / "evidence" / entry["file"]
            if Path(entry["file"]).name != entry["file"] or not path.is_file():
                problems.append(f"{entry['evidence']} is missing")
            elif sha256(path.read_bytes()) != entry["sha256"]:
                problems.append(f"{entry['evidence']} was changed")
            else:
                checked += 1
        elif entry["type"] == "report":
            reports, written = entry["files"], entry["n"]       # later reports replace earlier ones
    if (folder / "evidence").is_dir():
        problems += [f"evidence/{p.name} is not in the log" for p in sorted((folder / "evidence").iterdir())
                     if p.name not in saved]
    for name, digest in reports.items():
        path = folder / name
        if Path(name).name != name or not path.is_file():
            problems.append(f"{name} is missing")
        elif sha256(path.read_bytes()) != digest:
            problems.append(f"{name} was changed after it was written")
    sealed = next((e["n"] for e in entries if seal and e["hash"] == seal.lower()), 0)
    if seal and not sealed:
        problems.append("the seal you gave is not in this log, so entries were removed or this is another case")
    elif sealed < written and seal:
        problems.append("the seal you gave is older than the report files, so it covers the evidence but cannot vouch for the report. "
                        "Use the seal Hoopoe printed when it wrote this report")
    return {"ok": not problems, "entries": len(entries), "evidence_checked": checked,
            "reports_checked": len(reports), "seal": entries[-1]["hash"] if entries else None,
            "seal_matched": bool(sealed) if seal else None, "seal_covers_report": bool(written and sealed >= written) if seal else None, "problems": problems,
            **({} if seal else {"note": "Without a seal you kept somewhere else, this shows only that the files match their own log."})}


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
