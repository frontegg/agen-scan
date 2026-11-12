import unittest

from agenscan.rules import Scanner, card_ok, iban_ok, israeli_id_ok, luhn_ok
from tests import fixtures as fx


def ids(text):
    return sorted({m.rule_id for m in Scanner(b"k").scan(text)})


class RulesTest(unittest.TestCase):
    def test_secrets(self):
        self.assertEqual(ids(f"k={fx.AWS_KEY}"), ["aws_access_key"])
        self.assertEqual(ids(fx.GH_TOKEN), ["github_token"])
        self.assertEqual(ids(fx.CONN), ["connection_string"])
        self.assertEqual(ids("-----BEGIN RSA PRIVATE KEY-----"), ["private_key"])
        self.assertEqual(ids("sk-ant-" + "abc123DEF456ghi789JKL0"), ["anthropic_key"])
        self.assertEqual(ids("xoxb-" + "1234567890-abcdefghij"), ["slack_token"])

    def test_assignment_needs_a_real_value(self):
        self.assertEqual(ids('password = "Zx9Kq7Lm2Pw4"'), ["secret_assignment"])
        for placeholder in ('password = "your_password"', "api_key=${API_KEY}", "token: <token>",
                            "secret = changeme", "password=aaaaaaaa1"):
            self.assertEqual(ids(placeholder), [], placeholder)

    def test_cards(self):
        self.assertEqual(ids(f"card {fx.CARD}"), ["credit_card"])
        self.assertTrue(card_ok("378282246310005"))
        self.assertFalse(card_ok("4242424242424241"))
        self.assertFalse(card_ok("1794312084037012"))
        # digits inside an identifier, a timestamp or a decimal are not cards
        for text in ("id-4242424242424242", "v4242424242424242", "4242424242424242.50", "1794312084-0370"):
            self.assertEqual(ids(text), [], text)

    def test_personal_data(self):
        self.assertEqual(ids(f"ssn {fx.SSN}"), ["us_ssn"])
        self.assertEqual(ids("000-12-3456"), [])
        self.assertEqual(ids("ID number: 000000018"), ["israeli_id"])
        self.assertEqual(ids("order 000000018"), [])
        self.assertTrue(israeli_id_ok("000000018"))
        self.assertFalse(israeli_id_ok("000000019"))
        emails = " ".join(f"person{i}@example.com" for i in range(10))
        self.assertEqual(ids(emails), ["bulk_email_addresses"])
        self.assertEqual(ids("a@example.com b@example.com"), [])

    def test_iban_and_luhn(self):
        self.assertTrue(iban_ok("GB82 WEST 1234 5698 7654 32"))
        self.assertFalse(iban_ok("GB82 WEST 1234 5698 7654 33"))
        self.assertEqual(ids("pay GB82 WEST 1234 5698 7654 32 today"), ["iban"])
        self.assertTrue(luhn_ok("79927398713"))

    def test_placeholder_secrets_are_ignored(self):
        scanner = Scanner(b"k")
        for text in ("xoxb-your-token-here", "AKIA" + "IOSFODNN7" + "EXAMPLE", "password=xxxxxxxxxxxx",
                     "api_key=<your-api-key>"):
            self.assertEqual([m.rule_id for m in scanner.scan(text)], [], text)
            self.assertEqual(scanner.spans(text), [], text)
        self.assertGreaterEqual(scanner.placeholders, 2)

    def test_match_never_holds_the_value(self):
        m = next(Scanner(b"k").scan(fx.AWS_KEY))
        self.assertNotIn(fx.AWS_KEY, m.mask)
        self.assertNotIn(fx.AWS_KEY[4:12], m.mask)
        self.assertEqual(len(m.value_hash), 16)
        self.assertNotEqual(m.value_hash, next(Scanner(b"other").scan(fx.AWS_KEY)).value_hash)
        self.assertEqual(Scanner.mask("short"), "*****")

    def test_long_input_is_capped_and_fast(self):
        s = Scanner(b"k")
        list(s.scan("a" * 1_500_000))
        self.assertEqual(s.truncated, 1)
        list(s.scan("password=" + "a1" * 200_000))  # no catastrophic backtracking

    def test_code_heuristic(self):
        code = "\n".join(["def f(x):", "    return x"] * 5)
        self.assertTrue(Scanner(b"k").looks_like_code(code))
        self.assertFalse(Scanner(b"k").looks_like_code("please return the report\nthanks"))
        self.assertFalse(Scanner(b"k").looks_like_code(""))


if __name__ == "__main__":
    unittest.main()
