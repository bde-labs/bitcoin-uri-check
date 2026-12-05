from dataclasses import dataclass

NL = chr(10)
MAX_BYTES = 1000000
CHECKS = ("scheme", "address", "params", "pop")
SEVERITIES = ("error", "warning", "info")
TAGS = ("text", "example", "reference")
NETWORKS = ("mainnet", "testnet")
PAYMENT_KEYS = ("lightning", "lno", "pay", "sp", "bc", "tb")
HRP = {"mainnet": "bc", "testnet": "tb"}


class InputError(Exception):
    pass


@dataclass
class Finding:
    line: int
    check: str
    severity: str
    tag: str
    message: str
