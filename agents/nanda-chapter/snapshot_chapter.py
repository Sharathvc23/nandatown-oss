"""Write src/chapter.json from a live chapter's signed join document.

    python3 snapshot_chapter.py https://bayarea-agent-production.up.railway.app

The facts the agent answers from come from one place: the chapter's join
document, which the chapter signs (spec/0.7 §4.13). It is verified here as
an agent must verify it before trusting it: Ed25519 over the JCS bytes of
``payload``, by the key ``signed_by`` encodes, with ``payload.did`` equal to
``signed_by`` and ``payload.public_url`` equal to the URL fetched. Anything
that fails is refused and nothing is written. The signed document is kept
verbatim beside the facts so anyone can re-verify what the agent was given.

This copy is the agent's starting point and its identity pin: while it runs, the
agent re-fetches the same document (``src/live_facts.py``) and accepts a newer one
only if it verifies the same way and is signed by the same chapter did.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from join_document import (  # noqa: E402
    B58, JOIN_PATH, b58decode, did_key_public, facts_from, facts_sha256, jcs,
    verify_join)

__all__ = ["B58", "JOIN_PATH", "b58decode", "did_key_public", "facts_from",
           "jcs", "verify_join"]

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("chapter_url")
    ap.add_argument("--out", default=str(Path(__file__).parent / "src"
                                         / "chapter.json"))
    args = ap.parse_args()
    base = args.chapter_url.rstrip("/")
    if not base.startswith("https://"):
        print("refused: the chapter URL must be https", file=sys.stderr)
        return 2
    with urllib.request.urlopen(base + JOIN_PATH, timeout=20) as resp:
        raw = resp.read(262_144)
    doc = json.loads(raw)
    try:
        payload = verify_join(doc, base)
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    facts = facts_from(payload)
    snapshot = {
        "source": base + JOIN_PATH,
        "fetched_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "join_document": doc,
        "facts": facts,
        "sha256": facts_sha256(facts),
    }
    Path(args.out).write_text(json.dumps(snapshot, indent=2,
                                         ensure_ascii=False) + "\n",
                              encoding="utf-8")
    print(f"verified join document signed by {payload['did']};"
          f" wrote {args.out} (facts sha256 {snapshot['sha256'][:16]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
