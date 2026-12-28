import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build
import dat
import formats

net = ipaddress.ip_network


def site(code, *rules):
    return dat.domain_entry(code, rules)


class DatTests(unittest.TestCase):
    def test_round_trip(self):
        rules = [("keyword", "k"), ("regexp", r"^a\.B$"), ("domain", "example.com"), ("full", "a" * 200 + ".com")]
        nets = [net("10.0.0.0/8"), net("0.0.0.0/0"), net("2001:db8::/32")]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "x.dat"
            dat.write(path, {"x": site("x", *rules), "n": dat.network_entry("n", nets)})
            read = dat.read(path)
        self.assertEqual(dat.domains(read["x"]), set(rules))
        self.assertEqual(dat.networks(read["n"]), nets)

    def test_truncated_file_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "x.dat"
            dat.write(path, {"x": site("x", ("domain", "example.com"))})
            path.write_bytes(path.read_bytes()[:-3])
            with self.assertRaises(ValueError):
                dat.read(path)


class CountryTests(unittest.TestCase):
    def country(self, geosite, spec, custom=None):
        with tempfile.TemporaryDirectory() as work:
            for name, text in (custom or {}).items():
                (Path(work) / name).write_text(text)
            return build.country_domains({"s": {"geosite": geosite}}, spec, Path(work))

    def test_covered_names_are_pruned(self):
        rules, _ = self.country({"a": site("a", ("domain", "ru"), ("domain", "x.ru"), ("full", "ru"),
                                           ("domain", "aru"), ("full", "y.com"))}, {"domains": ["s:a"]})
        self.assertEqual(rules, [("domain", "aru"), ("domain", "ru"), ("full", "y.com")])

    def test_blocked_names_leave_the_list_or_become_exceptions(self):
        rules, exceptions = self.country(
            {"a": site("a", ("domain", "ru"), ("domain", "blocked.com"), ("domain", "bank.com")),
             "inside": site("inside", ("domain", "ru"), ("domain", "bank.com"), ("domain", "bank.ru")),
             "b": site("b", ("domain", "blocked.com"), ("domain", "news.ru"), ("domain", "bank.ru"),
                       ("domain", "bank.com"), ("domain", "abroad.org"))},
            {"domains": ["s:a", "s:inside"], "blocked": ["s:b"], "blocked_keep": ["s:inside"]})
        self.assertEqual(rules, [("domain", "bank.com"), ("domain", "ru")])
        self.assertEqual(exceptions, [("domain", "news.ru")])

    def test_custom_files(self):
        rules, exceptions = self.country(
            {"a": site("a", ("domain", "ir"), ("domain", "bad.com"))}, {"domains": ["s:a"]},
            {"direct.txt": "# note\nShop.com # why\nfull:one.org\n", "exclude.txt": "bad.com\nbad.ir\n"})
        self.assertEqual(rules, [("domain", "ir"), ("domain", "shop.com"), ("full", "one.org")])
        self.assertEqual(exceptions, [("domain", "bad.ir")])

    def test_unknown_category_is_refused(self):
        with self.assertRaisesRegex(ValueError, "s:missing"):
            self.country({}, {"domains": ["s:missing"]})


class CheckTests(unittest.TestCase):
    CONFIG = {"never_direct": ["telegram.org"], "never_direct_ips": ["8.8.8.8"], "max_drop_percent": 20}
    SPEC = {"min": {"domains": 1, "ipv4": 1, "ipv6": 1}, "direct": ["shop.ir"], "direct_ips": ["5.0.0.1"]}

    def check(self, previous=None, **changes):
        result = {"domains": [("domain", "ir")], "ipv4": [net("5.0.0.0/8")], "ipv6": [net("2001:db8::/32")], **changes}
        return build.check("ir", self.SPEC, self.CONFIG, result, previous or {})

    def test_good_list_passes(self):
        self.assertEqual(self.check({"domains": 1, "ipv4": 1, "ipv6": 1}), [])

    def test_each_problem_is_caught(self):
        for changes, expected in (
            ({"domains": [("domain", "ir"), ("domain", "org")]}, "telegram.org would go direct"),
            ({"domains": [("domain", "com")]}, "shop.ir is missing"),
            ({"ipv4": [net("5.0.0.0/8"), net("8.8.8.0/24")]}, "8.8.8.8 would go direct"),
            ({"ipv4": [net("6.0.0.0/8")]}, "5.0.0.1 is missing"),
            ({"ipv6": []}, "0 ipv6 rules"),
            ({"previous": {"ipv4": 2}}, "ipv4 fell from 2 to 1"),
        ):
            with self.subTest(expected):
                self.assertTrue(any(expected in problem for problem in self.check(**changes)))


class FormatTests(unittest.TestCase):
    def test_rule_lines(self):
        rules = [("domain", "ir"), ("full", "a.com"), ("regexp", "x")]
        self.assertEqual(list(formats.classical(rules, [net("5.0.0.0/8"), net("2001:db8::/32")], ",no-resolve")), [
            "DOMAIN-SUFFIX,ir", "DOMAIN,a.com", "IP-CIDR,5.0.0.0/8,no-resolve", "IP-CIDR6,2001:db8::/32,no-resolve"])
        self.assertEqual(formats.sing_box_source(rules)["rules"],
                         [{"domain_suffix": ["ir"], "domain": ["a.com"], "domain_regex": ["x"]}])


class ConfigTests(unittest.TestCase):
    def test_every_reference_names_a_source_and_custom_files_parse(self):
        config = json.loads((ROOT / "countries.json").read_text())
        references = config["extra_geosite"] + config["extra_geoip"]
        for code, spec in config["countries"].items():
            for key in ("domains", "blocked", "blocked_keep", "ips"):
                references += spec.get(key, [])
            for name in ("direct.txt", "exclude.txt"):
                build.read_custom(ROOT / "custom" / code / name)
        for reference in references:
            self.assertIn(reference.split(":")[0], config["sources"])


if __name__ == "__main__":
    unittest.main()
