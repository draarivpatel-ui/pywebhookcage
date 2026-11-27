"""Generated SSRF-safe outbound URL validation matrix tests."""
from __future__ import annotations

import unittest

from pywebhookcage import validate_ip_address, validate_webhook_url

from helpers import add_generated_test, expect_error, pair_resolver, public_resolver


class TestSsrfMatrix(unittest.TestCase):
    pass


def validate_public_host(host, **kwargs):
    options = {"resolver": public_resolver}
    options.update(kwargs)
    return validate_webhook_url("https://" + host + "/hook", **options)


class TestSsrfBehavior(unittest.TestCase):
    def test_https_public_hostname_validates(self):
        result = validate_public_host("example.com")
        self.assertEqual(result.scheme, "https")
        self.assertEqual(result.host, "example.com")
        self.assertEqual(result.port, 443)
        self.assertEqual(result.addresses, ("93.184.216.34",))
        self.assertEqual(result.url, "https://example.com/hook")

    def test_http_requires_explicit_opt_in(self):
        expect_error(self, lambda: validate_webhook_url("http://example.com/", resolver=public_resolver), "invalid_scheme")
        result = validate_webhook_url("http://example.com/", allow_http=True, resolver=public_resolver)
        self.assertEqual(result.scheme, "http")
        self.assertEqual(result.port, 80)

    def test_public_ipv4_literal_validates_without_dns(self):
        result = validate_webhook_url("https://8.8.8.8:8443/hook", resolve=False)
        self.assertEqual(result.host, "8.8.8.8")
        self.assertEqual(result.port, 8443)
        self.assertEqual(result.addresses, ())

    def test_public_ipv6_literal_validates_without_dns(self):
        result = validate_webhook_url("https://[2606:2800:220:1:248:1893:25c8:1946]/hook", resolve=False)
        self.assertEqual(result.host, "2606:2800:220:1:248:1893:25c8:1946")
        self.assertEqual(result.url, "https://[2606:2800:220:1:248:1893:25c8:1946]/hook")

    def test_dns_results_are_deduplicated(self):
        result = validate_webhook_url("https://example.com/", resolver=lambda host: ["8.8.8.8", "8.8.8.8", "9.9.9.9"])
        self.assertEqual(result.addresses, ("8.8.8.8", "9.9.9.9"))

    def test_resolve_false_is_explicit(self):
        result = validate_webhook_url("https://example.com/", resolve=False)
        self.assertEqual(result.addresses, ())

    def test_default_port_is_omitted_in_normalization(self):
        result = validate_webhook_url("https://example.com:443/hook", resolver=public_resolver)
        self.assertEqual(result.url, "https://example.com/hook")
        self.assertEqual(result.port, 443)

    def test_non_default_port_is_preserved(self):
        result = validate_webhook_url("https://example.com:8443/hook", resolver=public_resolver)
        self.assertEqual(result.url, "https://example.com:8443/hook")
        self.assertEqual(result.port, 8443)

    def test_path_and_query_are_preserved(self):
        result = validate_webhook_url("https://example.com/a/b?x=1&y=%32", resolver=public_resolver)
        self.assertTrue(result.url.endswith("/a/b?x=1&y=%32"))

    def test_ipv4_embedded_transition_forms_are_blocked_cross_version(self):
        addresses = [
            "::a9fe:a9fe",
            "::ffff:0:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::0808:0808",
            "64:ff9b:1:a9fe:a9:fe00::",
            "2606:4700::5efe:169.254.169.254",
            "2606:4700::200:5efe:a9fe:a9fe",
        ]
        for address in addresses:
            expect_error(self, lambda: validate_ip_address(address), "transitional_ip")

    def test_special_registry_gaps_do_not_depend_on_stdlib_patch_level(self):
        expect_error(self, lambda: validate_ip_address("192.0.0.8"), "non_global_ip")
        expect_error(self, lambda: validate_ip_address("3fff::1"), "non_global_ip")


VALID_HOSTNAMES = [
    "example.com", "a.example.com", "deep.api.example.com", "x-y.example.net",
    "xn--example.com", "a1.example.org", "1a.example.io", "a.b.c.d.example.co",
    "very-long-label-but-valid.example.com", "service-01.example.app",
]

for index, host in enumerate(VALID_HOSTNAMES):
    def make_valid_hostname(host):
        def test(self):
            self.assertEqual(validate_public_host(host).host, host)
        return test
    add_generated_test(TestSsrfMatrix, "test_valid_hostname_%02d" % index, make_valid_hostname(host))


def _make_valid_port(port):
    def test(self):
        result = validate_webhook_url("https://example.com:%d/hook" % port, resolver=public_resolver)
        self.assertEqual(result.port, port)
    return test


for port in [1, 10, 79, 80, 443, 444, 1024, 3000, 8000, 8080, 8443, 9443, 65535]:
    add_generated_test(TestSsrfMatrix, "test_valid_port_%05d" % port, _make_valid_port(port))


PRIVATE_OR_NONGLOBAL_IPS = [
    "0.0.0.0", "0.255.255.255", "10.0.0.1", "10.255.255.255", "100.64.0.1",
    "100.127.255.255", "127.0.0.1", "127.255.255.255", "169.254.0.1", "169.254.169.254",
    "172.16.0.1", "172.20.10.1", "172.31.255.255", "192.0.0.1", "192.0.2.1",
    "192.168.0.1", "192.168.1.254", "198.18.0.1", "198.19.255.255", "198.51.100.1",
    "203.0.113.1", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
]

for index, ip in enumerate(PRIVATE_OR_NONGLOBAL_IPS):
    def make_private_ip(ip):
        def test(self):
            expect_error(self, lambda: validate_webhook_url("https://" + ip + "/", allow_http=True, resolve=False), "non_global_ip")
        return test
    add_generated_test(TestSsrfMatrix, "test_ipv4_non_global_%02d" % index, make_private_ip(ip))


NON_GLOBAL_IPV6 = [
    "::", "::1", "fe80::1", "fe90::1", "fc00::1", "fd00::1", "ff02::1",
    "2001:db8::1", "2001:db8:ffff::1", "::ffff:192.168.1.1", "::ffff:8.8.8.8",
    "2002:0808:0808::1", "2002:7f00:0001::1", "2001:0000:0808:0808::1",
]

for index, ip in enumerate(NON_GLOBAL_IPV6):
    def make_ipv6(ip):
        def test(self):
            try:
                validate_webhook_url("https://[" + ip + "]/", resolve=False)
            except Exception as exc:
                self.assertIn(getattr(exc, "code", ""), ("non_global_ip", "transitional_ip"))
            else:
                self.fail("expected IPv6 target to be blocked")
        return test
    add_generated_test(TestSsrfMatrix, "test_ipv6_blocked_%02d" % index, make_ipv6(ip))


NUMERIC_BYPASSES = [
    "2130706433", "0x7f000001", "0X7F000001", "0177.0.0.1", "127.1", "127.0.1",
    "001.2.3.4", "1.2.3.04", "0x7f.1", "177.0x0.1", "0x7f.0x0.0x0.0x1",
    "4294967295", "0300.0250.0001.0001", "192.168.1", "192.168", "3232235521",
]

for index, host in enumerate(NUMERIC_BYPASSES):
    def make_numeric_bypass(host):
        def test(self):
            expect_error(self, lambda: validate_webhook_url("https://" + host + "/", resolve=False), "invalid_ip")
        return test
    add_generated_test(TestSsrfMatrix, "test_numeric_bypass_%02d" % index, make_numeric_bypass(host))


BAD_HOSTNAMES = [
    ("localhost", "blocked_host"),
    ("x.localhost", "blocked_host"),
    ("service.local", "blocked_host"),
    ("service.internal", "blocked_host"),
    ("service.lan", "blocked_host"),
    ("service.home", "blocked_host"),
    ("service.corp", "blocked_host"),
    ("service.test", "blocked_host"),
    ("service.invalid", "blocked_host"),
    ("metadata.google.internal", "blocked_host"),
    ("metadata", "blocked_host"),
    ("com", "blocked_host"),
    ("example", "blocked_host"),
    ("exa_mple.com", "invalid_host"),
    ("example..com", "invalid_host"),
    ("-example.com", "invalid_host"),
    ("example-.com", "invalid_host"),
    ("example.com-", "invalid_host"),
    ("a" * 64 + ".com", "invalid_host"),
    ("example.com.", "invalid_host"),
    ("exam%ple.com", "invalid_host"),
    ("example%.com", "invalid_host"),
    ("example..com.", "invalid_host"),
    (".example.com", "invalid_host"),
]

for index, (host, code) in enumerate(BAD_HOSTNAMES):
    def make_bad_hostname(host, code):
        def test(self):
            expect_error(self, lambda: validate_public_host(host), code)
        return test
    add_generated_test(TestSsrfMatrix, "test_bad_hostname_%02d" % index, make_bad_hostname(host, code))


MALFORMED_URLS = [
    ("", "invalid_url"),
    ("https://", "invalid_host"),
    ("https:///path", "invalid_host"),
    ("https://example.com/#fragment", "invalid_url"),
    ("https://user@example.com/", "invalid_url"),
    ("https://user:pass@example.com/", "invalid_url"),
    (" https://example.com/", "invalid_url"),
    ("https://example.com/ ", "invalid_url"),
    ("https://example.com/\n", "invalid_url"),
    ("https://example.com/\t", "invalid_url"),
    ("https://example.com/\x00", "invalid_url"),
    ("https://exámple.com/", "invalid_url"),
    ("ftp://example.com/", "invalid_scheme"),
    ("file:///etc/passwd", "invalid_scheme"),
    ("gopher://example.com/", "invalid_scheme"),
    ("ws://example.com/", "invalid_scheme"),
    ("wss://example.com/", "invalid_scheme"),
    ("https://example.com:0/", "invalid_port"),
    ("https://example.com:65536/", "invalid_port"),
    ("https://example.com:-1/", "invalid_port"),
    ("https://example.com:abc/", "invalid_port"),
    ("https://[::1/", "invalid_url"),
    ("https://::1/", "invalid_port"),
    ("https://[fe80::1%25eth0]/", "invalid_host"),
]

for index, (url, code) in enumerate(MALFORMED_URLS):
    def make_malformed_url(url, code):
        def test(self):
            expect_error(self, lambda: validate_webhook_url(url, resolver=public_resolver), code)
        return test
    add_generated_test(TestSsrfMatrix, "test_malformed_url_%02d" % index, make_malformed_url(url, code))


EXACT_POLICY_CASES = [
    ("example.com", True),
    ("EXAMPLE.COM", True),
    ("api.example.com", False),
    ("deep.api.example.com", False),
    ("evil-example.com", False),
    ("example.com.evil.net", False),
    ("notexample.com", False),
    ("examplexcom.net", False),
]

for index, (host, allowed) in enumerate(EXACT_POLICY_CASES):
    def make_exact_policy(host, allowed):
        def test(self):
            def run():
                return validate_webhook_url(
                    "https://" + host + "/",
                    allowed_hosts=["example.com"],
                    resolver=public_resolver,
                )
            if allowed:
                self.assertEqual(run().host, host.lower())
            else:
                expect_error(self, run, "host_policy")
        return test
    add_generated_test(TestSsrfMatrix, "test_exact_policy_%02d" % index, make_exact_policy(host, allowed))


SUFFIX_POLICY_CASES = [
    ("example.com", True),
    ("api.example.com", True),
    ("deep.api.example.com", True),
    ("evil-example.com", False),
    ("example.com.evil.net", False),
    ("notexample.com", False),
    ("examplexcom.net", False),
    ("badexample.com", False),
]

for index, (host, allowed) in enumerate(SUFFIX_POLICY_CASES):
    def make_suffix_policy(host, allowed):
        def test(self):
            def run():
                return validate_webhook_url(
                    "https://" + host + "/",
                    allowed_suffixes=["example.com"],
                    resolver=public_resolver,
                )
            if allowed:
                self.assertEqual(run().host, host.lower())
            else:
                expect_error(self, run, "host_policy")
        return test
    add_generated_test(TestSsrfMatrix, "test_suffix_policy_%02d" % index, make_suffix_policy(host, allowed))


BAD_POLICY_VALUES = [
    "", " ", "*.example.com", "exam*le.com", "https://example.com", "user@example.com",
    "example.com/path", "example.com:443", "example.com.", "-example.com", "example-.com",
]

for index, value in enumerate(BAD_POLICY_VALUES):
    def make_bad_policy(value):
        def test(self):
            expect_error(
                self,
                lambda: validate_webhook_url("https://example.com/", allowed_hosts=[value], resolver=public_resolver),
                "invalid_policy",
            )
        return test
    add_generated_test(TestSsrfMatrix, "test_bad_policy_%02d" % index, make_bad_policy(value))


BAD_DNS_ANSWERS = [
    (["127.0.0.1"], "non_global_ip"),
    (["10.0.0.1"], "non_global_ip"),
    (["169.254.169.254"], "non_global_ip"),
    (["192.168.1.1"], "non_global_ip"),
    (["::1"], "non_global_ip"),
    (["fe80::1"], "non_global_ip"),
    (["::ffff:8.8.8.8"], "transitional_ip"),
    (["2002:0808:0808::1"], "transitional_ip"),
    ([], "dns_resolution"),
    (["8.8.8.8"] * 33, "dns_resolution"),
]

for index, (answers, code) in enumerate(BAD_DNS_ANSWERS):
    def make_bad_dns(answers, code):
        def test(self):
            expect_error(
                self,
                lambda: validate_webhook_url("https://example.com/", resolver=lambda host: answers),
                code,
            )
        return test
    add_generated_test(TestSsrfMatrix, "test_bad_dns_%02d" % index, make_bad_dns(answers, code))


def _make_dns_exception(index):
    def test(self):
        def resolver(host):
            raise OSError("resolver failed")
        expect_error(self, lambda: validate_webhook_url("https://example.com/", resolver=resolver), "dns_resolution")
    return test


for index in range(6):
    add_generated_test(TestSsrfMatrix, "test_dns_exception_%02d" % index, _make_dns_exception(index))


def _make_ip_validation(ip):
    def test(self):
        self.assertEqual(str(validate_ip_address(ip)), ip)
    return test


for index, ip in enumerate(["8.8.8.8", "9.9.9.9", "1.1.1.1", "93.184.216.34"]):
    add_generated_test(TestSsrfMatrix, "test_validate_public_ip_%02d" % index, _make_ip_validation(ip))


if __name__ == "__main__":
    unittest.main()
