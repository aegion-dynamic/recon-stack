import unittest
from unittest.mock import patch

from recon_stack.modules.dns_analysis import DNSAnalyzer


class TestDNSRegression(unittest.TestCase):

    def setUp(self):
        self.analyzer = DNSAnalyzer("example.com")

    def test_ipv6_handling(self):
        cases = [
            ({"AAAA": {"error": "Timeout"}}, False),
            ({"AAAA": ["2001:db8::1"]}, True),
            ({"AAAA": []}, False),
            ({}, False),
        ]

        for records, expected in cases:
            with self.subTest(records=records):
                result = self.analyzer._generate_summary({"dns_records": records})
                self.assertEqual(result["has_ipv6"], expected)

    def test_cdn_detection(self):
        cases = [
            (["example.cloudfront.net."], True),
            (["cloudfront.net.example.com."], False),
            (["example.com."], False),
            ([], False),
            (["EXAMPLE.CLOUDFRONT.NET."], True),
            (["fakecloudfront.net."], False),
            (["example.fastly.com."], True),
            (["cloudfront.net."], True),
        ]

        for records, expected in cases:
            with self.subTest(records=records):
                self.assertEqual(self.analyzer._detect_cdn(records), expected)

    def test_ip_classification(self):
        cases = [
            (["13.32.10.20"], "AWS CloudFront"),
            (["13.320.1.1"], None),
            (["13.33.1.1"], None),
            (["192.0.2.10"], None),
            (["invalid-ip"], None),
            (["2001:db8::1"], None),
            ([], None),
            (["invalid-ip", "13.32.10.20"], "AWS CloudFront"),
        ]

        for addresses, expected in cases:
            with self.subTest(addresses=addresses):
                self.assertEqual(
                    self.analyzer._detect_cloud_provider(addresses), expected
                )

    def test_whois_normalization(self):
        fields = ["registrar_url", "name_servers", "status", "emails"]

        cases = [
            ("sample-value", ["sample-value"]),
            (["value1", "value2"], ["value1", "value2"]),
            (None, None),
            ("", None),
            ([], []),
            ("   ", None),
        ]

        for field in fields:
            for value, expected in cases:
                with self.subTest(field=field, value=value):
                    with patch(
                        "recon_stack.modules.dns_analysis.whois.whois",
                        return_value={field: value},
                    ):
                        result = self.analyzer._get_whois_info()
                        self.assertEqual(result[field], expected)

    def test_whois_error_reporting(self):
        target = "recon_stack.modules.dns_analysis.whois.whois"

        with patch(target, return_value={}):
            self.assertIsNone(self.analyzer._get_whois_info()["error"])

        cases = [
            TimeoutError("Simulated timeout"),
            ConnectionError("Connection failed"),
            RuntimeError("Unexpected failure"),
        ]

        for error in cases:
            with self.subTest(error=str(error)):
                with patch(target, side_effect=error):
                    result = self.analyzer._get_whois_info()
                    self.assertEqual(result["error"], str(error))

    def test_ptr_reverse_dns(self):
        import dns.resolver
        import dns.reversename

        cases = [
            {"A": ["192.0.2.10"]},
            {"AAAA": ["2001:db8::1"]},
            {"A": ["192.0.2.10"], "AAAA": ["2001:db8::1"]},
            {"A": ["192.0.2.10", "192.0.2.10"]},
            {},
            {"A": {"error": "Timeout"}},
        ]

        for records in cases:
            with self.subTest(records=records):
                addresses = []
                for key in ("A", "AAAA"):
                    values = records.get(key, [])
                    if isinstance(values, list):
                        addresses.extend(values)

                addresses = list(dict.fromkeys(addresses))

                with patch("dns.resolver.Resolver") as resolver:
                    resolve = resolver.return_value.resolve
                    resolve.return_value = ["host.example.com."]

                    result = self.analyzer._query_ptr_records(records)

                    expected = ["host.example.com."] if addresses else []
                    self.assertEqual(result, expected)
                    self.assertEqual(resolve.call_count, len(addresses))

                    queries = [
                        (str(call.args[0]), call.args[1])
                        for call in resolve.call_args_list
                    ]

                    expected_queries = [
                        (str(dns.reversename.from_address(ip)), "PTR")
                        for ip in addresses
                    ]

                    self.assertEqual(queries, expected_queries)

        for error in (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            with self.subTest(error=error):
                with patch("dns.resolver.Resolver") as resolver:
                    resolver.return_value.resolve.side_effect = error
                    self.assertEqual(
                        self.analyzer._query_ptr_records({"A": ["192.0.2.10"]}), []
                    )

        with patch("dns.resolver.Resolver") as resolver:
            resolver.return_value.resolve.side_effect = TimeoutError(
                "Simulated timeout"
            )
            with self.assertRaisesRegex(RuntimeError, "Simulated timeout"):
                self.analyzer._query_ptr_records({"A": ["192.0.2.10"]})

    def test_dns_risk_classification(self):
        cases = [
            {},
            {"A": ["192.0.2.10"]},
            {"A": {"error": "Timeout"}},
            {"AAAA": ["2001:db8::1"]},
            {"A": ["13.32.10.20"]},
            {"CNAME": ["example.cloudfront.net."]},
        ]

        for records in cases:
            with self.subTest(records=records):
                result = self.analyzer._generate_summary({"dns_records": records})
                self.assertEqual(result["risk_level"], "Unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
