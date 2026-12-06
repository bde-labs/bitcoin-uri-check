import contextlib
import io
import json
import os
import unittest
from typing import Dict, List, Tuple

from bitcoin_uri_check import cli, codec, pct
from bitcoin_uri_check.checks import audit_uri

HERE = os.path.dirname(os.path.abspath(__file__))
NL = chr(10)
BIP_EXAMPLE = "bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"
P2PKH = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
BECH32_V0 = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
BECH32M_V1 = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
TESTNET_V0 = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"


def audit(uri: str, structure: bool = False, network: str = "mainnet") -> List[Tuple[str, str, str]]:
    return [(f.check, f.severity, f.tag) for f in audit_uri(uri, 1, network, structure)]


def problems(uri: str, structure: bool = False, network: str = "mainnet") -> List[Tuple[str, str, str]]:
    return [k for k in audit(uri, structure, network) if k[1] != "info"]


def messages(uri: str, structure: bool = True) -> List[str]:
    return [f.message for f in audit_uri(uri, 1, "mainnet", structure)]


def run(args: List[str], files: Dict[str, bytes]) -> Tuple[int, str, str]:
    def reader(path: str) -> bytes:
        if path in files:
            return files[path]
        raise OSError("missing")

    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args, reader)
    return code, out.getvalue(), err.getvalue()


def sample(name: str) -> str:
    return os.path.join(HERE, "..", "samples", name)


class ValidTests(unittest.TestCase):
    def test_bech32_v0_upper_case_address(self) -> None:
        self.assertEqual(problems("bitcoin:" + BECH32_V0), [])

    def test_bech32m_v1_address_with_amount_and_label(self) -> None:
        self.assertEqual(problems("bitcoin:" + BECH32M_V1 + "?amount=20.3&label=Test"), [])

    def test_base58_p2pkh_with_amount_and_message(self) -> None:
        self.assertEqual(problems("bitcoin:" + P2PKH + "?amount=50&message=Donation%20for%20project%20xyz"), [])

    def test_base58_p2sh_address(self) -> None:
        self.assertEqual(problems("bitcoin:3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), [])

    def test_empty_body_with_lightning_prefix(self) -> None:
        self.assertEqual(audit("bitcoin:?lightning=lnbc420bogusinvoice"), [])

    def test_testnet_key_with_testnet_network(self) -> None:
        self.assertEqual(audit("bitcoin:?tb=" + TESTNET_V0, network="testnet"), [])
        self.assertEqual(audit("bitcoin:?tb=" + TESTNET_V0), [("address", "error", "reference")])

    def test_upper_case_uri_and_keys(self) -> None:
        self.assertEqual(audit("BITCOIN:" + BECH32_V0 + "?AMOUNT=1"), [])

    def test_lightning_without_known_prefix_is_warning(self) -> None:
        self.assertEqual(audit("bitcoin:?lightning=lnxx1"), [("params", "warning", "")])

    def test_other_payment_instruction_prefix_checks(self) -> None:
        self.assertEqual(audit("bitcoin:?lno=lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcgqgn3xp"), [])
        self.assertEqual(audit("bitcoin:?lno=LNO1QEXAMPLE"), [])
        self.assertEqual(audit("bitcoin:?lno="), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?lno=lno1"), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?lno=garbage"), [("params", "warning", "")])

        self.assertEqual(audit("bitcoin:?sp=sp1qq0uexample"), [])
        self.assertEqual(audit("bitcoin:?sp=tsp1qq0uexample"), [])
        self.assertEqual(audit("bitcoin:?sp=SP1QQ0UEXAMPLE"), [])
        self.assertEqual(audit("bitcoin:?sp="), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?sp=sp1"), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?sp=tsp1"), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?sp=garbage"), [("params", "warning", "")])

        self.assertEqual(audit("bitcoin:?pay=pay1qq0uexample"), [])
        self.assertEqual(audit("bitcoin:?pay=PAY1QQ0UEXAMPLE"), [])
        self.assertEqual(audit("bitcoin:?pay=payt1qq0uexample", network="testnet"), [])
        self.assertEqual(audit("bitcoin:?pay=PAYT1QQ0UEXAMPLE", network="testnet"), [])
        self.assertEqual(audit("bitcoin:?pay="), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?pay=pay1"), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?pay=payt1", network="testnet"), [("params", "warning", "")])
        self.assertEqual(audit("bitcoin:?pay=garbage"), [("params", "warning", "")])


class ChecksumTests(unittest.TestCase):
    def test_bip_example_fails_checksum_but_passes_structure_only(self) -> None:
        self.assertEqual(audit(BIP_EXAMPLE), [("address", "error", "text")])
        self.assertEqual(audit(BIP_EXAMPLE, structure=True), [])

    def test_bad_bech32_body_is_error(self) -> None:
        self.assertEqual(audit("bitcoin:bc1qufgy354j3kmvuch987xe4s40836x3h0lg8f5nq"), [("address", "error", "text")])

    def test_mixed_case_bech32_body_is_error(self) -> None:
        self.assertEqual(audit("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3T4"), [("address", "error", "text")])

    def test_wrong_network_and_version_are_errors(self) -> None:
        self.assertEqual(audit("bitcoin:" + P2PKH, network="testnet"), [("address", "error", "text")])
        self.assertEqual(audit("bitcoin:" + TESTNET_V0), [("address", "error", "text")])

    def test_codec_vectors(self) -> None:
        self.assertEqual(codec.base58check(P2PKH), (0, None))
        self.assertEqual(codec.base58check("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), (5, None))
        self.assertIsNone(codec.segwit_check(BECH32_V0, "bc"))
        self.assertIsNone(codec.segwit_check(BECH32M_V1, "bc"))
        self.assertEqual(codec.segwit_check(BECH32M_V1, "tb"), "prefix bc is not tb")
        self.assertEqual(codec.convert_bits([31, 31], 5, 8), None)

    def test_oversized_and_short_base58_are_rejected_without_decoding(self) -> None:
        self.assertEqual(codec.base58check("3" * 100000), (None, "base58check length must be 25 to 35 characters"))
        self.assertEqual(codec.base58check("1" * 24), (None, "base58check length must be 25 to 35 characters"))
        self.assertEqual(audit("bitcoin:" + ("3" * 100000)), [("address", "error", "text")])

    def test_structure_only_validates_parsed_bech32_hrp(self) -> None:
        self.assertEqual(audit("bitcoin:bc1x1qqqqqqqqq", structure=True), [("address", "error", "text")])
        self.assertIn("prefix bc1x is not bc", messages("bitcoin:bc1x1qqqqqqqqq", structure=True)[0])
        self.assertEqual(audit("bitcoin:?bc=bc1x1qqqqqqqqq", structure=True), [("address", "error", "text")])
        self.assertIn("bc value: prefix bc1x is not bc", messages("bitcoin:?bc=bc1x1qqqqqqqqq", structure=True)[0])
        self.assertEqual(audit("bitcoin:tb1x1qqqqqqqqq", structure=True, network="testnet"), [("address", "error", "text")])
        self.assertEqual(audit("bitcoin:?tb=tb1x1qqqqqqqqq", structure=True, network="testnet"), [("address", "error", "text")])
        self.assertEqual(audit("bitcoin:bc1qufgy354j3kmvuch987xe4s40836x3h0lg8f5nq", structure=True), [])
        self.assertEqual(audit("bitcoin:?bc=bc1qufgy354j3kmvuch987xe4s40836x3h0lg8f5nq", structure=True), [])


class InvalidUriTests(unittest.TestCase):
    def test_two_labels_is_text_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?label=Luke-Jr&label=Matt", structure=True), [("params", "error", "text")])

    def test_duplicate_amount_is_example_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=42&amount=10", structure=True), [("params", "error", "example")])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=42&amount=42", structure=True), [("params", "error", "example")])

    def test_pop_and_req_pop_together_is_text_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?pop=callback%3a&req-pop=callback%3a", structure=True), [("params", "error", "text")])

    def test_bc_key_with_testnet_address_is_example_error(self) -> None:
        self.assertEqual(problems("bitcoin:?bc=tb1qghfhmd4zh7ncpmxl3qzhmq566jk8ckq4gafnmq", structure=True), [("address", "error", "example")])

    def test_unknown_required_key_is_text_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?req-somethingyoudontunderstand=50", structure=True), [("params", "error", "text")])

    def test_unknown_key_is_info_only(self) -> None:
        self.assertEqual(audit(BIP_EXAMPLE + "?somethingyoudontunderstand=50", structure=True), [("params", "info", "text")])

    def test_comma_amount_is_text_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=50,000.00", structure=True), [("params", "error", "text")])

    def test_empty_amount_is_reference_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=", structure=True), [("params", "error", "reference")])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=.", structure=True), [("params", "error", "reference")])

    def test_amount_limits(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=21000001", structure=True), [("params", "error", "reference")])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=21000000.0", structure=True), [])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=0.123456789", structure=True), [("params", "warning", "")])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=.5", structure=True), [])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=1.", structure=True), [])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=" + ("0" * 5000), structure=True), [])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=1" + ("0" * 5000), structure=True), [("params", "error", "reference")])
        self.assertEqual(problems(BIP_EXAMPLE + "?amount=..", structure=True), [("params", "error", "text")])

    def test_raw_query_character_validation(self) -> None:
        self.assertEqual(problems("bitcoin:" + P2PKH + "?label=hello%20world"), [])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?label=caf%C3%A9"), [])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?label=hello world"), [("scheme", "error", "text")])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?label=caf\u00e9"), [("scheme", "error", "text")])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?label=a#frag"), [("scheme", "error", "text")])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?bad key=1"), [("scheme", "error", "text")])

    def test_empty_query_parameter_name_is_error(self) -> None:
        self.assertEqual(problems("bitcoin:" + P2PKH + "?=foo"), [("scheme", "error", "text")])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?="), [("scheme", "error", "text")])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?amount=1&=foo"), [("scheme", "error", "text")])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?"), [])
        self.assertEqual(problems("bitcoin:" + P2PKH + "?amount=1&"), [])
        files = {"a.txt": ("bitcoin:" + P2PKH + "?=foo" + NL).encode("utf-8")}
        code, out, err = run(["a.txt"], files)
        self.assertEqual((code, err), (1, ""))
        self.assertIn("query parameter has an empty name", out)

    def test_scheme_and_empty_body_errors(self) -> None:
        self.assertEqual(audit("https://example.com"), [("scheme", "error", "text")])
        self.assertEqual(audit("bitcoin:"), [("scheme", "error", "text")])
        self.assertEqual(audit("bitcoin:?amount=1"), [("scheme", "error", "text")])

    def test_bad_percent_escape_is_error(self) -> None:
        self.assertEqual(problems("bitcoin:?lightning=lnbc1&label=%2"), [("scheme", "error", "text")])
        self.assertEqual(pct.decode("%e9"), ("", "percent-decoded bytes are not UTF-8"))
        self.assertEqual(pct.decode("a%20b"), ("a b", None))


class PopTests(unittest.TestCase):
    def test_custom_callback_prints_the_onchain_callback(self) -> None:
        uri = BIP_EXAMPLE + "?pop=initiatingapp%3a"
        self.assertEqual(problems(uri, structure=True), [])
        self.assertIn("wallet would open initiatingapp:onchain=<payment info> after payment", messages(uri))

    def test_pop_with_web_scheme_is_text_warning(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?pop=https%3aiwantyouripaddress.com", structure=True), [("pop", "warning", "text")])

    def test_req_pop_with_web_scheme_is_text_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?req-pop=https%3aevilwebsite.com", structure=True), [("pop", "error", "text")])

    def test_req_pop_with_tel_is_reference_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?req-pop=tel%3a123", structure=True), [("pop", "error", "reference")])
        self.assertEqual(problems(BIP_EXAMPLE + "?pop=data%3atext", structure=True), [("pop", "warning", "reference")])

    def test_bad_percent_escape_in_pop_is_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?pop=%zz", structure=True), [("scheme", "error", "text")])

    def test_pop_without_scheme_is_error(self) -> None:
        self.assertEqual(problems(BIP_EXAMPLE + "?pop=nocolon", structure=True), [("pop", "error", "text")])

    def test_pop_with_malformed_scheme_syntax_is_error(self) -> None:
        for bad in ("1bad%3a", "bad_scheme%3a", "bad%20scheme%3a", "%3arest", "+lead%3a", "-lead%3a", ".lead%3a"):
            self.assertEqual(problems(BIP_EXAMPLE + "?req-pop=" + bad, structure=True), [("pop", "error", "text")], bad)
            self.assertEqual(problems(BIP_EXAMPLE + "?pop=" + bad, structure=True), [("pop", "error", "text")], bad)
        self.assertEqual(problems(BIP_EXAMPLE + "?req-pop=my-app+v1.2%3a", structure=True), [])

    def test_empty_body_pop_uses_the_instruction_key(self) -> None:
        self.assertIn("wallet would open app:lightning=<payment info> after payment", messages("bitcoin:?lightning=lnbc1&pop=app%3a"))

    def test_pop_reports_all_alternative_payment_methods(self) -> None:
        uri = BIP_EXAMPLE + "?lightning=lnbc420bogusinvoice&pop=app%3a%3f"
        self.assertEqual(problems(uri, structure=True), [])
        self.assertIn(
            "wallet would open app:?onchain=<payment info> or app:?lightning=<payment info> after payment depending on the payment method used",
            messages(uri),
        )
        multi_empty = "bitcoin:?lightning=lnbc420bogusinvoice&lno=lno1qexample&pop=app%3a%3f"
        self.assertEqual(problems(multi_empty, structure=True), [])
        self.assertIn(
            "wallet would open app:?lightning=<payment info> or app:?lno=<payment info> after payment depending on the payment method used",
            messages(multi_empty),
        )
        dup_key = "bitcoin:?lightning=lnbc1&lightning=lnbc2&pop=app%3a"
        self.assertIn("wallet would open app:lightning=<payment info> after payment", messages(dup_key))
        no_method = "bitcoin:?pop=app%3a"
        self.assertEqual(audit(no_method, structure=True), [("scheme", "error", "text")])


class CliAndSampleTests(unittest.TestCase):
    def test_valid_sample_exits_0(self) -> None:
        code, out, err = run([sample("valid.txt")], {sample("valid.txt"): read(sample("valid.txt"))})
        self.assertEqual((code, err), (0, ""))
        self.assertIn("files: 1, uris: 6, errors: 0, warnings: 0", out)

    def test_testnet_sample_needs_the_network_flag(self) -> None:
        files = {"t.txt": read(sample("valid_testnet.txt"))}
        self.assertEqual(run(["--network", "testnet", "t.txt"], files)[0], 0)
        self.assertEqual(run(["t.txt"], files)[0], 1)

    def test_fail_sample_exits_1(self) -> None:
        code, out, err = run([sample("fail.txt")], {sample("fail.txt"): read(sample("fail.txt"))})
        self.assertEqual((code, err), (1, ""))
        self.assertIn("files: 1, uris: 15, errors: 15, warnings: 0", out)

    def test_structure_fail_sample_exits_1_under_both_modes(self) -> None:
        files = {"s.txt": read(sample("structure_fail.txt"))}
        code, out, err = run(["--structure-only", "s.txt"], files)
        self.assertEqual(code, 1)
        self.assertIn("uris: 8, errors: 8", out)
        self.assertEqual(run(["s.txt"], files)[0], 1)

    def test_non_utf8_file_exits_2(self) -> None:
        code, out, err = run(["a.txt"], {"a.txt": bytes([255, 254, 65])})
        self.assertEqual((code, out, err), (2, "", "error: a.txt: not valid UTF-8" + NL))

    def test_unreadable_file_and_bad_options_exit_2(self) -> None:
        self.assertEqual(run(["gone.txt"], {}), (2, "", "error: gone.txt: cannot read file" + NL))
        for argv in (["--bogus", "a.txt"], [], ["--network", "regtest", "a.txt"], ["--json", "--json", "a.txt"], ["--network"]):
            self.assertEqual(run(argv, {"a.txt": b""})[0], 2)

    def test_blank_and_comment_lines_are_skipped(self) -> None:
        text = ("# comment" + NL + NL + "  bitcoin:" + P2PKH + "  " + NL).encode("utf-8")
        code, out, err = run(["a.txt"], {"a.txt": text})
        self.assertEqual((code, out), (0, "files: 1, uris: 1, errors: 0, warnings: 0" + NL))

    def test_text_and_json_output(self) -> None:
        files = {"a.txt": ("# x" + NL + BIP_EXAMPLE + NL).encode("utf-8")}
        code, out, err = run(["a.txt"], files)
        expected = "a.txt:2 address error [text]: address 175tWpb8K1S7...: base58check checksum mismatch" + NL + "files: 1, uris: 1, errors: 1, warnings: 0" + NL
        self.assertEqual((code, out), (1, expected))
        data = json.loads(run(["--json", "a.txt"], files)[1])
        self.assertEqual((data["errors"], data["findings"][0]["line"], data["findings"][0]["tag"]), (1, 2, "text"))

    def test_structure_only_flag_is_passed_through(self) -> None:
        files = {"a.txt": (BIP_EXAMPLE + NL).encode("utf-8")}
        self.assertEqual(run(["--structure-only", "a.txt"], files)[0], 0)


def read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


if __name__ == "__main__":
    unittest.main()
