"""Sources that are not web lookups: an offline phone-number check and two well-known passive tools.

Tools are optional. They run with a fixed argument list, never through a local shell, and either on this
computer or on one machine you name in HOOPOE_SSH_HOST (for example a Kali VM).
"""

from __future__ import annotations

from collections.abc import Callable
import dataclasses
import json
import os
import re
import shlex
import shutil
import subprocess
from typing import Any

from .sources import MAX_LIST, UNSTATED, Obs, _hostnames, text

MAX_OUTPUT = 4 * 1024 * 1024


class ToolError(Exception):
    """A tool could not run. The message is safe to store."""


@dataclasses.dataclass(frozen=True)
class LocalTool:
    name: str
    kind: str
    title: str
    program: str
    args: tuple[str, ...]
    timeout: int
    parse: Callable[[str, str], list[Obs]]
    origin: str = "several"
    grade: str = "aggregator"
    terms: str = "check"
    note: str = ""
    control: bool = False               # also run it on a made-up name and drop sites that match both


# Many subfinder sources repeat a dataset Hoopoe also reads itself. Any that is not listed here does not
# say where its names come from, so it cannot count as separate proof.
SUBFINDER_ORIGINS = {
    **dict.fromkeys(("crtsh", "crtname", "certspotter", "digitorus", "merklemap", "shodanct", "censys"), "certificate-logs"),
    "waybackarchive": "internet-archive", "commoncrawl": "common-crawl", "shodan": "shodan", "urlscan": "urlscan",
    "virustotal": "virustotal", "github": "github-code",
}


def _subfinder(name: str, output: str) -> list[Obs]:
    found: dict[str, set[str]] = {}
    for line in output.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            for host in _hostnames(name, [item.get("host", "")]):
                sources = item.get("sources") or [item.get("source", "")]
                found.setdefault(host, set()).update(text(s, 40) for s in sources if s)
    return [Obs("hostname", host, {"via": "subfinder: " + ", ".join(sorted(via))}, origins=tuple(sorted({SUBFINDER_ORIGINS.get(s, UNSTATED) for s in via or {""}})))
            for host, via in sorted(found.items())][:MAX_LIST]


def _maigret(name: str, output: str) -> list[Obs]:
    out = []
    for line in re.sub(r"\x1b\[[0-9;]*m", "", output).splitlines():
        found = re.match(r"\s*\[\+\]\s+([^:]{1,60}):\s+(https?://\S{4,300})\s*$", line)
        if found:
            site, url = text(found.group(1), 60), found.group(2)
            if url.startswith("https://gist.github.com/"):      # the same account as github.com, not a second one
                site, url = "GitHub", url.replace("//gist.", "//", 1)
            out.append(Obs("account", url, {"site": site, "via": "Maigret"}, "possible"))
    return out[:MAX_LIST]


TOOLS = {t.name: t for t in (
    LocalTool("subfinder", "domain", "Subdomains from many passive sources (subfinder)", "subfinder",
              ("-d", "{target}", "-silent", "-duc", "-oJ", "-cs", "-timeout", "10", "-max-time", "1"), 100, _subfinder),
    LocalTool("maigret", "username", "Accounts on the 500 busiest sites (Maigret)", "maigret",
              ("{target}", "--top-sites", "500", "--timeout", "8", "--retries", "0", "--no-recursion",
               "--no-autoupdate", "--no-color", "--no-progressbar"), 240, _maigret, grade="community",
              control=True),
)}


def ssh_host() -> str | None:
    host = os.environ.get("HOOPOE_SSH_HOST", "").strip()
    if host and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,120}", host):
        raise ToolError("HOOPOE_SSH_HOST must be one plain SSH host name")
    return host or None


def command(tool: LocalTool, target: str) -> list[str] | None:
    args = [part.replace("{target}", target) for part in tool.args]
    program = shutil.which(tool.program)
    if program:
        return [program, *args]
    host = ssh_host()
    if host and shutil.which("ssh"):
        remote = 'PATH="$HOME/.local/bin:$PATH" exec ' + shlex.join([tool.program, *args])
        return ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, remote]
    return None


def run(tool: LocalTool, target: str) -> str:
    argv = command(tool, target)
    if argv is None:
        raise ToolError(f"{tool.program} is not installed")
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=tool.timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ToolError("the tool took too long") from None
    except OSError as exc:
        raise ToolError(f"the tool could not start ({type(exc).__name__})") from None
    if done.returncode == 127:
        raise ToolError(f"{tool.program} is not installed on the SSH host")
    if done.returncode != 0:
        raise ToolError(f"the tool stopped with code {done.returncode}")
    return done.stdout[:MAX_OUTPUT].decode("utf-8", "replace")


def phone_available() -> bool:
    try:
        import phonenumbers  # noqa: F401
    except ImportError:
        return False
    return True


def phone(number: str) -> tuple[dict, list[Obs]]:
    """Read a number against public numbering plans. Nothing leaves the computer."""
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone

    parsed = phonenumbers.parse(number)
    kinds = {getattr(phonenumbers.PhoneNumberType, n): n.replace("_", " ").lower()
             for n in dir(phonenumbers.PhoneNumberType) if n.isupper()}
    facts: dict[str, Any] = {
        "valid": phonenumbers.is_valid_number(parsed),
        "written": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "country": geocoder.country_name_for_number(parsed, "en"),
        "area": geocoder.description_for_number(parsed, "en"),
        "line_type": kinds.get(phonenumbers.number_type(parsed), "unknown"),
        "first_carrier": carrier.name_for_number(parsed, "en"),
        "time_zones": list(timezone.time_zones_for_number(parsed)),
        "library": f"phonenumbers {phonenumbers.__version__}",
    }
    out = [Obs("phone.valid", "matches a real numbering range" if facts["valid"] else "does not match any numbering range")]
    if facts["valid"]:
        place = facts["country"] or "unknown country"
        if facts["area"] and facts["area"] != facts["country"]:
            place += f", {facts['area']}"
        out += [Obs("phone.type", facts["line_type"]), Obs("phone.region", place, {"meaning": "where the number was issued, not where it is"})]
        if facts["first_carrier"]:
            out.append(Obs("phone.carrier", facts["first_carrier"], {"meaning": "first assigned carrier; numbers can move"}, "possible"))
    return facts, out
