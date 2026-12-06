import hashlib
from typing import List, Optional, Tuple

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32 = 1
BECH32M = 0x2BC830A3


MIN_BASE58_LEN = 25
MAX_BASE58_LEN = 35


def base58check(text: str) -> Tuple[Optional[int], Optional[str]]:
    """Return (version byte, error) for a 25-byte base58check payload (version, 20-byte hash, 4-byte checksum)."""
    if not MIN_BASE58_LEN <= len(text) <= MAX_BASE58_LEN:
        return None, "base58check length must be 25 to 35 characters"
    if any(c not in B58 for c in text):
        return None, "character outside the base58 alphabet"
    n = 0
    for c in text:
        n = n * 58 + B58.index(c)
    ones = len(text) - len(text.lstrip("1"))
    raw = bytes(ones) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(raw) != 25:
        return None, "decodes to " + str(len(raw)) + " bytes, expected 25"
    if hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] != raw[21:]:
        return None, "base58check checksum mismatch"
    return raw[0], None


def polymod(values: List[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= GEN[i]
    return chk


def convert_bits(data: List[int], frm: int, to: int) -> Optional[List[int]]:
    acc = 0
    bits = 0
    out: List[int] = []
    for v in data:
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & ((1 << to) - 1))
    if bits >= frm or ((acc << (to - bits)) & ((1 << to) - 1)):
        return None
    return out


def bech32_split(text: str) -> Tuple[str, List[int], Optional[str]]:
    """Return (hrp, 5-bit data including the 6 checksum values, error). Does not verify the checksum."""
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        return "", [], "character outside US-ASCII 33 to 126"
    if text != text.lower() and text != text.upper():
        return "", [], "mixed upper and lower case in one bech32 string"
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text) or len(text) > 90:
        return "", [], "bad bech32 length or separator"
    if any(c not in CHARSET for c in text[pos + 1:]):
        return "", [], "character outside the bech32 alphabet"
    return text[:pos], [CHARSET.index(c) for c in text[pos + 1:]], None


def segwit_check(text: str, hrp: str) -> Optional[str]:
    """Full BIP 173 / BIP 350 check of a segwit address with the expected HRP; returns an error or None."""
    got, data, err = bech32_split(text)
    if err is not None:
        return err
    if got != hrp:
        return "prefix " + got + " is not " + hrp
    expand = [ord(c) >> 5 for c in got] + [0] + [ord(c) & 31 for c in got]
    check = polymod(expand + data)
    if check not in (BECH32, BECH32M):
        return "bech32 checksum mismatch"
    version = data[0]
    program = convert_bits(data[1:-6], 5, 8)
    if version > 16 or program is None or not 2 <= len(program) <= 40:
        return "bad witness version or program"
    if version == 0 and (check != BECH32 or len(program) not in (20, 32)):
        return "witness v0 needs bech32 and a 20 or 32 byte program"
    if version != 0 and check != BECH32M:
        return "witness v1 and above need bech32m"
    return None
