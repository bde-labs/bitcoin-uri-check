from typing import Optional

from .codec import B58, CHARSET, base58check, bech32_split, segwit_check
from .model import HRP

VERSIONS = {"mainnet": (0x00, 0x05), "testnet": (0x6F, 0xC4)}
PREFIXES = {"mainnet": "13", "testnet": "mn2"}


def check_body(body: str, network: str, structure_only: bool) -> Optional[str]:
    """Check a base58 or bech32 address body for the network; returns an error message or None."""
    hrp = HRP[network]
    if body.lower().startswith(hrp + "1"):
        if structure_only:
            got, _, err = bech32_split(body)
            if err is not None:
                return err
            if got != hrp:
                return "prefix " + got + " is not " + hrp
            return None if 14 <= len(body) <= 90 else "bad bech32 length"
        return segwit_check(body, hrp)
    if body.lower().startswith(("bc1", "tb1")):
        return "bech32 prefix " + body[:3].lower() + " does not match " + network
    if body[:1] not in PREFIXES[network]:
        return "does not start like a " + network + " base58 or bech32 address"
    if structure_only:
        if any(c not in B58 for c in body):
            return "character outside the base58 alphabet"
        return None if 26 <= len(body) <= 35 else "base58 address length is not 26 to 35"
    version, err = base58check(body)
    if err is not None:
        return err
    if version not in VERSIONS[network]:
        return "version byte " + str(version) + " is not valid for " + network
    return None


def check_key_value(key: str, value: str, network: str, structure_only: bool) -> Optional[str]:
    """Check the value of a bc or tb query key; the value must be a segwit address with the key as prefix."""
    if not value.lower().startswith(key + "1"):
        return key + " value must be a bech32 address starting " + key + "1"
    if structure_only:
        got, _, err = bech32_split(value)
        if err is not None:
            return err
        if got != key:
            return "prefix " + got + " is not " + key
        return None if 14 <= len(value) <= 90 else "bad bech32 length"
    return segwit_check(value, key)
