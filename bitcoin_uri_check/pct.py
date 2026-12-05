from typing import Optional, Tuple

HEX = "0123456789abcdefABCDEF"


def decode(s: str) -> Tuple[str, Optional[str]]:
    """Percent-decode once (RFC 3986). Returns (text, error); error is None when the input is valid."""
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c == "%":
            digits = s[i + 1:i + 3]
            if len(digits) < 2 or any(d not in HEX for d in digits):
                return "", "bad percent escape " + show(s[i:i + 3])
            out.append(int(digits, 16))
            i += 3
        else:
            out.extend(c.encode("utf-8"))
            i += 1
    try:
        return out.decode("utf-8"), None
    except UnicodeDecodeError:
        return "", "percent-decoded bytes are not UTF-8"


def show(s: str) -> str:
    """Printable ASCII only, so messages never carry control or non-ASCII characters."""
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in s)
