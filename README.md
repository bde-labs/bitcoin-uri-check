# bitcoin-uri-check

Offline checker for synthetic bitcoin: payment links against BIP 321.

[![Checks](https://github.com/bde-labs/bitcoin-uri-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/bitcoin-uri-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

An offline checker for lists of made-up `bitcoin:` payment links (the kind inside wallet QR codes), against BIP 321, the standard that replaced BIP 21. It reads text files only. It never pays, signs, decodes invoices or contacts anything.

This is an engineering demo on synthetic and published test-vector addresses. It is not a wallet and not financial advice. Never use it to approve a payment: BIP 321 says "Clients MUST NOT act on URIs without getting the user's authorization".

## Run

```
python3 -B -m bitcoin_uri_check [--json] [--network mainnet|testnet] [--structure-only] FILE...
bash check
```

Each file is UTF-8 text with one URI per line; blank lines and lines starting with `#` are skipped. `--structure-only` skips address checksums (the BIP's own example addresses fail their checksums on purpose) and only checks the character set, prefix and length.

Output is one line per finding, `<file>:<line> <check-id> <severity> [tag]: <message>`, then a totals line. Exit 0: no `error`. Exit 1: at least one `error`. Exit 2: an unreadable or non-UTF-8 file or an unknown option (one `error:` line on stderr, nothing on stdout).

## Rule sources

Each finding says where its rule comes from:

- `[text]`: the BIP 321 text (for example two `label` parameters, an unknown `req-` parameter, a comma in an amount).
- `[example]`: only the BIP's "Invalid URIs" examples (for example a repeated `amount`, or `bc=` holding a testnet address). The normative duplicate rule names only label, message and pop.
- `[reference]`: only the reference parser (rust-bitcoin/bitcoin-payment-instructions), for example an empty amount, an amount above 21,000,000 BTC, or the callback schemes ftp, ws, wss, ssh, tel, data and blob that the text does not name.
- No tag: a note from this tool alone, such as more than 8 decimal places or a `lightning` value without a BOLT 11 prefix.

## Checks

- `scheme`: `bitcoin:` (any case), percent-decoding with bad escapes as errors, and an empty body only with a payment instruction (`lightning`, `lno`, `pay`, `sp`, `bc`, `tb`).
- `address`: base58check (versions 0x00 and 0x05 on mainnet, 0x6f and 0xc4 on testnet) or bech32 (witness v0) and bech32m (v1 to v16) with the right prefix; mixed case is an error; `bc` and `tb` keys must hold segwit addresses with that prefix and the selected network.
- `params`: amount format, duplicates, `req-` handling, and prefix checks for `lightning`, `lno`, `sp`, and `pay`.
- `pop`: the proof-of-payment callback scheme. `pop` with a browser-type scheme is a warning (pay, never open it); `req-pop` with one is an error (do not pay). The callback the wallet would open is printed for other schemes.

## Limits and notes

- Lightning invoices (BOLT 11 and 12), silent-payment and BIP 351 values are not decoded; only prefixes are checked.
- Whether BIP 321 will add normative text for duplicate `amount` or decimal places is open.
- DNS payment instructions (BIP 353), network lookups, QR decoding and building transactions are out of scope.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own URI list
uvx --from git+https://github.com/bde-labs/bitcoin-uri-check bitcoin-uri-check path/to/uris.txt

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/bitcoin-uri-check
bitcoin-uri-check path/to/uris.txt

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/bitcoin-uri-check.git && cd bitcoin-uri-check
python3 -B -m bitcoin_uri_check samples/valid.txt
```

The bundled clean sample exits 0 and prints:

```
files: 1, uris: 6, errors: 0, warnings: 0
```

## Contributing

Bug reports, sanitized fixtures, and rule ideas are welcome. Open an [issue](https://github.com/bde-labs/bitcoin-uri-check/issues) or start a [discussion](https://github.com/bde-labs/bitcoin-uri-check/discussions). Run `bash check` from the repository root.
