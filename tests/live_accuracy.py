"""Measure the username sites over the internet. This is not part of the normal tests.

It asks every site about names nobody should have, and about one account that exists there. Those accounts
carry the name of an organisation, a service or a bot, not a private person. Run it with: python tests/live_accuracy.py
"""

import concurrent.futures as futures
from pathlib import Path
import random
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hoopoe_osint import __version__, investigate, keys, scope, store

KNOWN = {"github": "github", "gitlab": "gitlab-bot", "codeberg": "forgejo", "launchpad": "ubuntu-security", "dockerhub": "bitnami", "npm": "types",
         "huggingface": "huggingface", "stackoverflow": "Community", "devto": "thepracticaldev", "hackernews": "whoishiring", "codeforces": "Codeforces",
         "bluesky": "atproto", "mastodon": "Mastodon", "telegram": "telegram", "keybase": "chia", "wikipedia": "SineBot", "lichess": "lichess",
         "chesscom": "chesscom", "steam": "valve", "soundcloud": "soundcloud", "gravatar": "gravatar"}
PARTS = ["vor", "qui", "zam", "lek", "tru", "mib", "osh", "nax", "pel", "guf", "dri", "wex"]


def ask(root: Path, name: str, usernames: list[str], sources: set[str], held: dict) -> list[dict]:
    data = scope.new_case([("username", u) for u in usernames], purpose="Measure the username sites", authority="Made-up names and official service accounts",
                          accountable="Whoever runs this script", person_basis="legal", case_id=name)
    case = store.Case.create(data, root)
    investigate.Runner(case, held=held, tools=False, only=sources).run()
    return [e for e in case.entries if e["type"] == "check"]


def main() -> None:
    sites, held = sorted(KNOWN), keys.load()
    made_up = ["".join(random.choices(PARTS, k=4)) + str(random.randint(10, 99)) for _ in range(5)]
    with tempfile.TemporaryDirectory() as folder, futures.ThreadPoolExecutor(6) as pool:
        root = Path(folder)
        real = [c for checks in pool.map(lambda s: ask(root, f"known-{s}", [KNOWN[s]], {f"user-{s}"}, held), sites) for c in checks]
        fake = ask(root, "made-up", made_up, {f"user-{s}" for s in sites}, held)
    print(f"Hoopoe {__version__}, {scope.stamp()}\n\nAccounts that exist")
    for c in real:
        print(f"  {c['status']:<11} {c['source'][5:]:<14} {c['target']:<18} {c['note']}")
    print("\nNames nobody should have: " + ", ".join(made_up))
    for c in fake:
        if c["status"] != "nothing":
            print(f"  {c['status']:<11} {c['source'][5:]:<14} {c['target']:<18} {c['note']}")
    for label, checks in (("exist", real), ("made up", fake)):
        print(f"\n{label}: " + ", ".join(f"{s} {sum(c['status'] == s for c in checks)}" for s in sorted({c["status"] for c in checks})) + f" (of {len(checks)})")


if __name__ == "__main__":
    main()
