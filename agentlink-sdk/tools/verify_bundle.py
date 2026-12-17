#!/usr/bin/env python3
"""AgentLink offline verification bundle CLI (SPEC §12.6).

Build a self-contained, manifest-signed verification bundle, or verify one
without an account or network access:

  python3 tools/verify_bundle.py build  --chain chain.json --keystore ks.json \
      -o bundle.json [--messages messages.json] [--expected-did AGENT=DID] ...
  python3 tools/verify_bundle.py verify bundle.json [--json] \
      [--expected-did AGENT=DID] [--require-did-binding] \
      [--require-did-host-match] [--live-resolve] [--allowed-domain D]

Exit codes: 0 = verification passed, 1 = verification failed / build error,
2 = usage or input error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

SDK_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SDK_ROOT not in sys.path:
    sys.path.insert(0, SDK_ROOT)

from agentlink import (  # noqa: E402
    DidWebResolver, KeyStore, build_verification_bundle, verify_bundle,
)


def _load_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _parse_expected(items) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise SystemExit(f"invalid --expected-did {raw!r}; expected AGENT_ID=DID")
        agent, did = raw.split("=", 1)
        agent, did = agent.strip(), did.strip()
        if not agent or not did:
            raise SystemExit(f"invalid --expected-did {raw!r}; expected AGENT_ID=DID")
        out[agent] = did
    return out


def cmd_build(args) -> int:
    try:
        chains = [_load_json(p) for p in args.chain]
        if len(chains) == 1:
            chains = chains[0]
        ks_data = _load_json(args.keystore)
        keystore = KeyStore.load_or_create(args.keystore, ks_data["agent_id"])
        messages = None
        if args.messages:
            data = _load_json(args.messages)
            messages = data.get("messages", []) if isinstance(data, dict) else data
        resolver = DidWebResolver(allowed_domains=args.allowed_domain) \
            if args.allowed_domain else None
        bundle = build_verification_bundle(
            chains, keystore=keystore, messages=messages,
            snapshot_did_web=not args.no_snapshot, did_resolver=resolver,
            require_did_binding=args.require_did_binding,
            require_did_host_match=args.require_did_host_match,
            expected_dids=_parse_expected(args.expected_did),
        )
    except Exception as ex:
        print(f"build failed: {ex}", file=sys.stderr)
        return 1
    text = json.dumps(bundle, ensure_ascii=False, indent=2)
    if args.output == "-":
        print(text)
    else:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"bundle written: {args.output} "
              f"(size={os.path.getsize(args.output)} bytes)", file=sys.stderr)
    return 0


def cmd_verify(args) -> int:
    try:
        bundle = _load_json(args.bundle)
    except Exception as ex:
        print(f"cannot read bundle: {ex}", file=sys.stderr)
        return 2
    resolver = None
    if args.live_resolve or args.allowed_domain:
        resolver = DidWebResolver(allowed_domains=args.allowed_domain or None)
    result = verify_bundle(
        bundle, resolver=resolver,
        expected_dids=_parse_expected(args.expected_did),
        require_did_binding=True if args.require_did_binding else None,
        require_did_host_match=True if args.require_did_host_match else None,
    )
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(result.to_text())
    return 0 if result.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_bundle.py",
        description="Build or verify offline AgentLink verification bundles")
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="build a manifest-signed verification bundle")
    b.add_argument("--chain", action="append", required=True,
                   help="exported identity chain JSON (repeatable)")
    b.add_argument("--keystore", required=True,
                   help="exporter's current keystore JSON (signs the manifest)")
    b.add_argument("--messages", help="JSON list of signed envelopes or {envelope, receipts}")
    b.add_argument("-o", "--output", default="-", help="output path (default stdout)")
    b.add_argument("--expected-did", action="append", default=[],
                   metavar="AGENT_ID=DID")
    b.add_argument("--require-did-binding", action="store_true")
    b.add_argument("--require-did-host-match", action="store_true")
    b.add_argument("--allowed-domain", action="append", default=[],
                   help="whitelist for snapshotting did:web documents")
    b.add_argument("--no-snapshot", action="store_true",
                   help="do not embed did:web DID document snapshots")
    b.set_defaults(func=cmd_build)

    v = sub.add_parser("verify", help="verify a bundle offline (default)")
    v.add_argument("bundle", help="bundle JSON path")
    v.add_argument("--json", action="store_true", help="emit JSON report")
    v.add_argument("--expected-did", action="append", default=[],
                   metavar="AGENT_ID=DID")
    v.add_argument("--require-did-binding", action="store_true")
    v.add_argument("--require-did-host-match", action="store_true")
    v.add_argument("--live-resolve", action="store_true",
                   help="resolve did:web online instead of using snapshots")
    v.add_argument("--allowed-domain", action="append", default=[],
                   help="with --live-resolve: did:web host whitelist")
    v.set_defaults(func=cmd_verify)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
