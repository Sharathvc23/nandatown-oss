"""Write src/chapter.json from a live chapter's signed join document.

    python3 snapshot_chapter.py https://bayarea-agent-production.up.railway.app

The facts the agent answers from come from one place: the chapter's join
document, which the chapter signs (spec/0.7 §4.13). It is verified here as
an agent must verify it before trusting it: Ed25519 over the JCS bytes of
``payload``, by the key ``signed_by`` encodes, with ``payload.did`` equal to
``signed_by`` and ``payload.public_url`` equal to the URL fetched. Anything
that fails is refused and nothing is written. The signed document is kept
verbatim beside the facts so anyone can re-verify what the agent was given.

Run from a host with network access; the agent itself fetches nothing.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

JOIN_PATH = "/.well-known/nanda-chapter-join.json"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + raw


def did_key_public(did: str) -> bytes:
    if not did.startswith("did:key:z"):
        raise ValueError(f"not a did:key: {did!r}")
    raw = b58decode(did[len("did:key:z"):])
    if raw[:2] != b"\xed\x01" or len(raw) != 34:
        raise ValueError("did:key is not an Ed25519 key")
    return raw[2:]


def jcs(value) -> bytes:
    """RFC 8785 for documents without floats, which the join document is."""
    def check(v):
        if isinstance(v, float):
            raise ValueError("floats are not expected in a join document")
        if isinstance(v, dict):
            for x in v.values():
                check(x)
        elif isinstance(v, list):
            for x in v:
                check(x)
    check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def verify_join(doc: dict, fetched_from: str) -> dict:
    payload, signer = doc.get("payload"), doc.get("signed_by")
    if not isinstance(payload, dict) or not isinstance(signer, str):
        raise ValueError("join document has no payload or signer")
    signature = base64.b64decode(doc.get("signature", ""), validate=True)
    try:
        Ed25519PublicKey.from_public_bytes(did_key_public(signer)).verify(
            signature, jcs(payload))
    except InvalidSignature:
        raise ValueError("join document signature does not verify") from None
    if payload.get("did") != signer:
        raise ValueError("payload.did differs from signed_by")
    if str(payload.get("public_url", "")).rstrip("/") \
            != fetched_from.rstrip("/"):
        raise ValueError("payload.public_url differs from the URL fetched")
    if (payload.get("promises") or {}).get("never_asks_for_secrets") is not True:
        raise ValueError("the join document does not promise never to ask"
                         " for secrets")
    return payload


def facts_from(payload: dict) -> dict:
    """What the agent may say. Endpoints are listed, never member data."""
    return {
        "chapter_name": payload.get("name"),
        "chapter_id": payload.get("chapter_id"),
        "chapter_did": payload.get("did"),
        "chapter_url": payload.get("public_url"),
        "admission": payload.get("admission"),
        "signing": payload.get("signing"),
        "profiles": payload.get("profiles"),
        "promises": payload.get("promises"),
        "naming": payload.get("naming"),
        "endpoints": {name: f"{e.get('method')} {e.get('path')}"
                      f" (auth: {e.get('auth')})"
                      for name, e in (payload.get("endpoints") or {}).items()
                      if isinstance(e, dict)},
    }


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
        "sha256": hashlib.sha256(jcs(facts)).hexdigest(),
    }
    Path(args.out).write_text(json.dumps(snapshot, indent=2,
                                         ensure_ascii=False) + "\n",
                              encoding="utf-8")
    print(f"verified join document signed by {payload['did']};"
          f" wrote {args.out} (facts sha256 {snapshot['sha256'][:16]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
