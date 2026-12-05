import json
import sys
from typing import Any, Callable, Dict, List, Optional

from .checks import audit_uri
from .model import MAX_BYTES, NETWORKS, NL, Finding, InputError

USAGE = "error: expected [--json] [--network mainnet|testnet] [--structure-only] FILE..."


def read_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(MAX_BYTES + 1)


def decode(data: bytes) -> str:
    if len(data) > MAX_BYTES:
        raise InputError("larger than " + str(MAX_BYTES) + " bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("not valid UTF-8")


def audit_text(text: str, network: str, structure_only: bool) -> List[Finding]:
    found: List[Finding] = []
    count = 0
    for number, raw in enumerate(text.split(NL), 1):
        uri = raw.strip()
        if uri == "" or uri.startswith("#"):
            continue
        count += 1
        found.extend(audit_uri(uri, number, network, structure_only))
    return found


def main(argv: List[str], read: Optional[Callable[[str], bytes]] = None) -> int:
    reader = read or read_file
    as_json = False
    structure_only = False
    network = "mainnet"
    paths: List[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--json" and not as_json:
            as_json = True
        elif a == "--structure-only" and not structure_only:
            structure_only = True
        elif a == "--network" and i + 1 < len(argv) and argv[i + 1] in NETWORKS:
            network = argv[i + 1]
            i += 1
        elif a.startswith("--") or a == "":
            sys.stderr.write(USAGE + NL)
            return 2
        else:
            paths.append(a)
        i += 1
    if not paths:
        sys.stderr.write(USAGE + NL)
        return 2
    results: List[List[Finding]] = []
    uris = 0
    for p in paths:
        try:
            text = decode(reader(p))
        except OSError:
            sys.stderr.write("error: " + p + ": cannot read file" + NL)
            return 2
        except InputError as exc:
            sys.stderr.write("error: " + p + ": " + str(exc) + NL)
            return 2
        uris += sum(1 for r in text.split(NL) if r.strip() != "" and not r.strip().startswith("#"))
        results.append(audit_text(text, network, structure_only))
    counts = {"error": 0, "warning": 0, "info": 0}
    lines: List[str] = []
    shown: List[Dict[str, Any]] = []
    for p, found in zip(paths, results):
        for f in found:
            counts[f.severity] += 1
            tag = " [" + f.tag + "]" if f.tag else ""
            lines.append(p + ":" + str(f.line) + " " + f.check + " " + f.severity + tag + ": " + f.message)
            shown.append({"file": p, "line": f.line, "check": f.check, "severity": f.severity, "tag": f.tag, "message": f.message})
    if as_json:
        print(json.dumps({"findings": shown, "files": len(paths), "uris": uris, "errors": counts["error"], "warnings": counts["warning"]}, sort_keys=True))
    else:
        for line in lines:
            print(line)
        print("files: " + str(len(paths)) + ", uris: " + str(uris) + ", errors: " + str(counts["error"]) + ", warnings: " + str(counts["warning"]))
    return 1 if counts["error"] else 0


def main_cli() -> None:
    raise SystemExit(main(sys.argv[1:]))
