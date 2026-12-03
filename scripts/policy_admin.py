"""Submit and review policy-as-code changes through the authenticated SOC API."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

import httpx


MAX_POLICY_BYTES = 65_536


def _id(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,79}", value):
        raise argparse.ArgumentTypeError("Expected a SOC identifier")
    return value


def _operator_origin(value):
    try:
        target = urlsplit(value)
        if (target.hostname and target.username is None and target.password is None
                and not target.query and not target.fragment and target.path in {"", "/"}
                and not any(char.isspace() for char in value) and "\\" not in value
                and (target.scheme == "https" or (
                    target.scheme == "http" and target.hostname in {"localhost", "127.0.0.1", "::1"}))):
            target.port
            return value.rstrip("/")
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("Use an HTTPS origin or loopback HTTP")


def _file(path):
    formats = {".yaml": "yaml", ".yml": "yaml", ".json": "json"}
    format_name = formats.get(path.suffix.lower())
    if format_name is None:
        raise ValueError("Use a .yaml, .yml or .json policy file")
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_POLICY_BYTES + 1)
        if not 0 < len(data) <= MAX_POLICY_BYTES:
            raise ValueError("Policy file size is outside the permitted range")
        return {"format": format_name, "content": data.decode("utf-8-sig")}
    except (OSError, UnicodeError):
        raise ValueError("Unable to read the UTF-8 policy file") from None


def _request(args):
    verb = args.command
    if verb in {"publish", "review"}:
        path = f"/admin/policy-changes/{args.change_id}"
        body = {"candidate_digest": args.digest}
        if verb == "review":
            return f"{path}/review", {**body, "verdict": "reject" if args.reject else "approve"}
        if args.reason:
            body["reason"] = args.reason
        return f"{path}/publish", body

    path = f"/admin/agents/{args.agent_id}"
    if verb == "rollback":
        return f"{path}/policy-rollbacks", {"expected_version": args.expected_version, "source_version": args.source_version}
    body = _file(args.file)
    if verb == "propose":
        return f"{path}/policy-drafts/file", {**body, "expected_version": args.expected_version}
    if verb == "dry-run":
        body["limit"] = args.limit
        if args.before is not None:
            body["before"] = args.before
    return f"{path}/policy/{verb}", body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", type=_operator_origin, default="http://127.0.0.1:8765")
    commands = parser.add_subparsers(dest="command", required=True)
    for verb in ("validate", "dry-run", "diff", "propose", "rollback"):
        command = commands.add_parser(verb)
        command.add_argument("agent_id", type=_id)
        if verb != "rollback":
            command.add_argument("file", type=Path)
        if verb in {"propose", "rollback"}:
            command.add_argument("--expected-version", required=True, type=int)
        if verb == "rollback":
            command.add_argument("--source-version", required=True, type=int)
        if verb == "dry-run":
            command.add_argument("--limit", default=100, type=int)
            command.add_argument("--before", type=int)
    for verb in ("review", "publish"):
        command = commands.add_parser(verb)
        command.add_argument("change_id", type=_id)
        command.add_argument("digest")
        if verb == "review":
            command.add_argument("--reject", action="store_true")
        else:
            command.add_argument("--reason")

    args = parser.parse_args()
    token = os.getenv("SOC_POLICY_OPERATOR_KEY")
    if not token:
        parser.error("Set SOC_POLICY_OPERATOR_KEY in the environment")
    try:
        path, body = _request(args)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        with httpx.Client(base_url=args.url, follow_redirects=False, trust_env=False, timeout=15.0) as client:
            response = client.post(path, headers={"Authorization": f"Bearer {token}"}, json=body)
            if not response.is_success:
                code = response.json()["error"]["code"]
                if not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z_]{0,79}", code):
                    raise ValueError
                print(f"HTTP {response.status_code} {code}", file=sys.stderr)
                return 1
            result = response.json()
            print(json.dumps(result, indent=2, ensure_ascii=True))
            if args.command == "validate" and not result["validation"]["supported"]:
                return 1
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        print("SOC request failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
