import re
from typing import Callable, List, Optional, Tuple

from . import pct
from .address import check_body, check_key_value
from .model import CHECKS, HRP, PAYMENT_KEYS, SEVERITIES, Finding

KNOWN = ("amount", "label", "message", "pop") + PAYMENT_KEYS
TEXT_SCHEMES = ("http", "https", "file", "javascript", "mailto")
REFERENCE_SCHEMES = ("ftp", "ws", "wss", "ssh", "tel", "data", "blob")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
MAX_SUPPLY = 21000000
MAX_SUPPLY_DIGITS = len(str(MAX_SUPPLY))
DIGITS = "0123456789"
QUERY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$'()*+,;=:@/?%"
)


def _check_query_chars(raw: str) -> Optional[str]:
    for c in raw:
        if c not in QUERY_CHARS:
            return f"disallowed raw URI query character U+{ord(c):04X}"
    return None


def parse_amount(value: str) -> Tuple[str, Optional[str]]:
    """Return (severity, message) when the amount is wrong, with the rule source in the message prefix."""
    if value in ("", "."):
        return "reference", "amount is empty or a bare dot; the ABNF allows it, the prose and the reference parser do not"
    whole, dot, frac = value.partition(".")
    if any(c not in DIGITS for c in whole) or (dot == "." and any(c not in DIGITS for c in frac)):
        return "text", "amount must be decimal BTC with a period and no commas"
    normalized_whole = whole.lstrip("0") or "0"
    if len(normalized_whole) > MAX_SUPPLY_DIGITS:
        return "reference", "amount is above 21,000,000 BTC"
    whole_num = int(normalized_whole)
    if whole_num > MAX_SUPPLY or (whole_num == MAX_SUPPLY and frac.strip("0") != ""):
        return "reference", "amount is above 21,000,000 BTC"
    return "", None


def audit_uri(uri: str, line: int, network: str, structure_only: bool) -> List[Finding]:
    out: List[Finding] = []

    def add(check: str, severity: str, tag: str, message: str) -> None:
        out.append(Finding(line, check, severity, tag, message))

    if not uri.lower().startswith("bitcoin:"):
        add("scheme", "error", "text", "scheme must be bitcoin: (case-insensitive)")
        return out
    body, _, query = uri[8:].partition("?")
    params: List[Tuple[str, str]] = []
    for piece in query.split("&"):
        if piece == "":
            continue
        key, _, value = piece.partition("=")
        if key == "":
            add("scheme", "error", "text", "query parameter has an empty name")
            continue
        key_err = _check_query_chars(key)
        value_err = _check_query_chars(value) if key_err is None else None
        if key_err is None and value_err is None:
            key_text, key_err = pct.decode(key)
            value_text, value_err = pct.decode(value)
        if key_err is not None or value_err is not None:
            add("scheme", "error", "text", "query parameter " + pct.show(key) + ": " + str(key_err or value_err))
            continue
        params.append((key_text.lower(), value_text))
    keys = [k[4:] if k.startswith("req-") else k for k, _ in params]
    if body == "" and not any(k in PAYMENT_KEYS for k in keys):
        add("scheme", "error", "text", "empty address body and no payment instruction (" + ", ".join(PAYMENT_KEYS) + ")")
    if body != "":
        err = check_body(body, network, structure_only)
        if err is not None:
            add("address", "error", "text", "address " + pct.show(body[:12]) + "...: " + err)
    for key, value in params:
        base = key[4:] if key.startswith("req-") else key
        if base in ("bc", "tb"):
            err = check_key_value(base, value, network, structure_only)
            if err is not None:
                add("address", "error", "example" if "must be a bech32" in err else "text", err if err.startswith(base + " value") else base + " value: " + err)
            elif base != HRP[network]:
                add("address", "error", "reference", base + " value is not a " + network + " address")
        elif base == "amount":
            tag, message = parse_amount(value)
            if message is not None:
                add("params", "error", tag, message)
            elif "." in value and len(value.partition(".")[2]) > 8:
                add("params", "warning", "", "amount has more than 8 decimal places; the text does not address this")
        elif base == "lightning" and not value.lower().startswith(("lnbc", "lntb")):
            add("params", "warning", "", "lightning value does not start with lnbc, lntb or lnbcrt (prefix only; invoices are not decoded)")
        elif base == "lno" and not (value.lower().startswith("lno1") and len(value) > 4):
            add("params", "warning", "", "lno value does not start with lno1 (prefix only; offers are not decoded)")
        elif base == "sp" and not (
            (value.lower().startswith("sp1") and len(value) > 3)
            or (value.lower().startswith("tsp1") and len(value) > 4)
        ):
            add("params", "warning", "", "sp value does not start with sp1 or tsp1 (prefix only; silent-payment addresses are not decoded)")
        elif base == "pay" and not (
            (value.lower().startswith("pay1") and len(value) > 4)
            or (value.lower().startswith("payt1") and len(value) > 5)
        ):
            add("params", "warning", "", "pay value does not start with pay1 or payt1 (prefix only; payment codes are not decoded)")
        elif base not in KNOWN:
            if key.startswith("req-"):
                add("params", "error", "text", "unknown required parameter " + pct.show(key) + ": the whole URI is invalid")
            else:
                add("params", "info", "text", "unknown parameter " + pct.show(key) + " is ignored")
    for name in ("label", "message"):
        if keys.count(name) > 1:
            add("params", "error", "text", "parameter " + name + " appears " + str(keys.count(name)) + " times")
    if keys.count("pop") > 1:
        add("params", "error", "text", "pop or req-pop appears " + str(keys.count("pop")) + " times")
    if keys.count("amount") > 1:
        add("params", "error", "example", "amount appears " + str(keys.count("amount")) + " times; only the BIP examples ban this")
    instructions: List[str] = []
    if body != "":
        instructions.append("onchain")
    for k in keys:
        if k in PAYMENT_KEYS and k not in instructions:
            instructions.append(k)
    for key, value in params:
        if key in ("pop", "req-pop"):
            audit_pop(key, value, instructions, add)
    out.sort(key=lambda f: (CHECKS.index(f.check), SEVERITIES.index(f.severity), f.message))
    return out


def audit_pop(key: str, value: str, instructions: List[str], add: Callable[[str, str, str, str], None]) -> None:
    scheme, colon, _ = value.partition(":")
    if colon == "" or SCHEME_RE.fullmatch(scheme) is None:
        add("pop", "error", "text", key + " value is not a URI prefix with a valid scheme")
        return
    lowered = scheme.lower()
    tag = "text" if lowered in TEXT_SCHEMES else ("reference" if lowered in REFERENCE_SCHEMES else "")
    if tag == "":
        if len(instructions) == 1:
            add("pop", "info", "", "wallet would open " + pct.show(value) + instructions[0] + "=<payment info> after payment")
        elif len(instructions) > 1:
            callbacks = " or ".join(pct.show(value) + inst + "=<payment info>" for inst in instructions)
            add("pop", "info", "", "wallet would open " + callbacks + " after payment depending on the payment method used")
    elif key == "req-pop":
        add("pop", "error", tag, "req-pop callback scheme " + lowered + " opens a browser-type handler; the wallet MUST NOT initiate payment")
    else:
        add("pop", "warning", tag, "pop callback scheme " + lowered + " must not be opened; pay without opening it")
