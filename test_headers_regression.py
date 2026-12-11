"""Regression tests for HTTP header analysis reliability."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import requests
from requests.structures import CaseInsensitiveDict
from urllib3._collections import HTTPHeaderDict

from recon_stack.modules.headers_review import HeadersReviewer


class HeadersRegressionTests(unittest.TestCase):

    def setUp(self):
        self.reviewer = HeadersReviewer("example.com")

    def run_with_headers(self, headers):
        with patch.object(
            self.reviewer,
            "_get_http_headers",
            return_value=headers
        ):
            return self.reviewer.run()

    def test_case_insensitive_headers(self):
        for name in [
            "Content-Security-Policy",
            "content-security-policy",
            "CONTENT-SECURITY-POLICY"
        ]:
            with self.subTest(name=name):
                result = self.run_with_headers({
                    name: "default-src 'self'"
                })
                self.assertTrue(
                    result["security_headers"]
                    ["Content-Security-Policy"]["present"]
                )

    def test_request_failures(self):
        for error in [
            requests.exceptions.Timeout,
            requests.exceptions.ConnectionError,
            requests.exceptions.SSLError
        ]:
            with self.subTest(error=error):
                with patch(
                    "recon_stack.modules.headers_review.requests.head",
                    side_effect=error("Simulated failure")
                ):
                    result = self.reviewer.run()

                self.assertEqual(
                    result["summary"]["status"], "failed"
                )
                self.assertEqual(
                    result["summary"]["risk_level"], "Unknown"
                )
                self.assertIsNone(result["security_score"])
                self.assertIsNone(
                    result["summary"]["security_score"]
                )

    def test_recommendation_types(self):
        result = self.run_with_headers({
            "X-Frame-Options": "INVALID"
        })

        for header in result["security_headers"].values():
            recommendation = header["recommendation"]

            self.assertTrue(
                recommendation is None
                or isinstance(recommendation, str)
            )

    def test_summary_counts(self):
        result = self.run_with_headers({
            "X-Frame-Options": "DENY"
        })

        self.assertEqual(
            result["summary"]["total_headers"], 1
        )
        self.assertEqual(
            result["summary"]["security_headers_missing"], 5
        )

    def test_header_coverage(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin",
            "Permissions-Policy": "camera=()"
        }

        for sample, expected in [
            (headers, 100),
            (dict(list(headers.items())[:3]), 50),
            ({}, 0)
        ]:
            with self.subTest(expected=expected):
                result = self.run_with_headers(sample)

                self.assertEqual(
                    result["security_score"], expected
                )
                self.assertEqual(
                    result["summary"]["security_score"],
                    expected
                )

    def test_cookie_attribute_detection(self):
        cases = [
            ("session=SecureHttpOnly; Path=/", False, False),
            ("session=abc; secure; httponly", True, True),
            ("session=abc; Secure", True, False),
            ("session=abc; HttpOnly", False, True)
        ]

        for value, secure, http_only in cases:
            with self.subTest(value=value):
                result = self.reviewer._analyze_cookies({
                    "set-cookie": value
                })

                cookie = result["cookies"][0]

                self.assertEqual(cookie["secure"], secure)
                self.assertEqual(cookie["http_only"], http_only)

    def test_multiple_raw_cookies(self):
        raw = HTTPHeaderDict()

        raw.add(
            "Set-Cookie",
            "session=secret123; Secure; HttpOnly; SameSite=Lax"
        )
        raw.add(
            "Set-Cookie",
            "preference=dark; Path=/"
        )
        raw.add(
            "Set-Cookie",
            "language=en; Expires=Wed, 21 Oct 2030 07:28:00 GMT; Secure"
        )

        response = SimpleNamespace(
            status_code=200,
            headers=CaseInsensitiveDict({
                "Set-Cookie": raw["Set-Cookie"]
            }),
            raw=SimpleNamespace(headers=raw)
        )

        with patch(
            "recon_stack.modules.headers_review.requests.head",
            return_value=response
        ):
            result = self.reviewer.run()

        cookies = result["cookie_analysis"]["cookies"]

        self.assertEqual(len(cookies), 3)
        self.assertTrue(cookies[0]["secure"])
        self.assertFalse(cookies[1]["secure"])
        self.assertEqual(cookies[2]["name"], "language")
        self.assertTrue(cookies[2]["secure"])

        serialized = json.dumps(result)

        self.assertNotIn("secret123", serialized)
        self.assertNotIn("dark", serialized)

    def test_cookie_fallback(self):
        response = SimpleNamespace(
            status_code=200,
            headers=CaseInsensitiveDict({
                "Set-Cookie": "fallback=abc; Secure"
            }),
            raw=None
        )

        with patch(
            "recon_stack.modules.headers_review.requests.head",
            return_value=response
        ):
            result = self.reviewer.run()

        self.assertEqual(
            result["summary"]["status"], "completed"
        )

        cookies = result["cookie_analysis"]["cookies"]

        self.assertEqual(len(cookies), 1)
        self.assertEqual(cookies[0]["name"], "fallback")

    def test_header_value_validation(self):
        cases = [
            ("X-Frame-Options", "DENY", True),
            ("X-Frame-Options", "SAMEORIGIN", True),
            ("X-Frame-Options", "INVALID-DENY", False),
            ("X-Frame-Options", "INVALID", False),
            ("X-Content-Type-Options", "nosniff", True),
            ("X-Content-Type-Options", "invalid-nosniff", False),
            ("Referrer-Policy", "strict-origin", True),
            ("Referrer-Policy", "invalid-origin", False),
            ("Strict-Transport-Security", "max-age=31536000", True),
            ("Strict-Transport-Security", "max-age=invalid", False),
            ("Strict-Transport-Security", "includeSubDomains", False),
            ("Strict-Transport-Security", "max-age=-100", False)
        ]

        for name, value, expected in cases:
            with self.subTest(name=name, value=value):
                result = self.reviewer._analyze_header_value(
                    name, value
                )
                self.assertEqual(result["valid"], expected)

    def test_cache_and_cors_integration(self):
        result = self.run_with_headers({
            "cache-control": "no-store",
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true"
        })

        cache = result["cache_analysis"]["analysis"]
        cors = result["cors_analysis"]["analysis"]

        self.assertTrue(cache["cache_control"]["no_store"])
        self.assertTrue(cors["origin"]["wildcard"])
        self.assertTrue(cors["credentials"]["enabled"])
        self.assertEqual(cors["origin"]["risk"], "Unknown")
        self.assertEqual(cors["credentials"]["risk"], "Unknown")

    def test_legacy_xss_guidance(self):
        result = self.reviewer._analyze_header_value(
            "X-XSS-Protection", "0"
        )

        self.assertFalse(result["recommendations"])

        result = self.reviewer._analyze_header_value(
            "X-XSS-Protection", "1; mode=block"
        )

        self.assertTrue(any(
            "deprecated" in item
            for item in result["recommendations"]
        ))

    def test_optional_header_recommendations(self):
        result = self.run_with_headers({})

        for name, config in self.reviewer.security_headers.items():
            if not config["required"]:
                with self.subTest(header=name):
                    self.assertIsNone(
                        result["security_headers"][name]
                        ["recommendation"]
                    )



    def test_target_url_preservation(self):
        cases = [
            ("example.com", "https://example.com"),
            ("http://example.com", "http://example.com"),
            ("https://example.com/login", "https://example.com/login"),
            ("https://example.com:8443/login", "https://example.com:8443/login"),
            ("example.com:8080", "https://example.com:8080"),
            ("https://example.com/login?a=1", "https://example.com/login?a=1"),
            ("https://example.com/login#section", "https://example.com/login")
        ]

        for target, expected in cases:
            with self.subTest(target=target):
                reviewer = HeadersReviewer(target)

                response = SimpleNamespace(
                    status_code=200,
                    headers=CaseInsensitiveDict({}),
                    raw=None
                )

                with patch(
                    "recon_stack.modules.headers_review.requests.head",
                    return_value=response
                ) as mock:
                    result = reviewer.run()

                mock.assert_called_once_with(
                    expected,
                    timeout=10,
                    allow_redirects=False
                )

                self.assertEqual(
                    result["summary"]["status"], "completed"
                )

    def test_http_status_handling(self):
        for status in [301, 302, 307, 308, 401, 403, 404, 405, 429, 500, 503]:
            with self.subTest(status=status):
                response = SimpleNamespace(
                    status_code=status,
                    headers=CaseInsensitiveDict({}),
                    raw=None
                )

                with patch(
                    "recon_stack.modules.headers_review.requests.head",
                    return_value=response
                ) as mock:
                    result = self.reviewer.run()

                self.assertEqual(
                    result["summary"]["status"], "failed"
                )
                self.assertIsNone(result["security_score"])
                self.assertEqual(
                    result["summary"]["risk_level"], "Unknown"
                )
                self.assertIn(
                    str(status), result["summary"]["error"]
                )
                mock.assert_called_once()

    def test_redirect_scope(self):
        response = SimpleNamespace(
            status_code=302,
            headers=CaseInsensitiveDict({
                "Location": "https://outside.example.org"
            }),
            raw=None
        )

        with patch(
            "recon_stack.modules.headers_review.requests.head",
            return_value=response
        ) as mock:
            result = self.reviewer.run()

        mock.assert_called_once_with(
            "https://example.com",
            timeout=10,
            allow_redirects=False
        )

        self.assertEqual(
            result["summary"]["status"], "failed"
        )
        self.assertIsNone(result["security_score"])

    def test_invalid_targets(self):
        for target in [
            "ftp://example.com",
            "https://",
            "https://user:password@example.com"
        ]:
            with self.subTest(target=target):
                reviewer = HeadersReviewer(target)

                with patch(
                    "recon_stack.modules.headers_review.requests.head"
                ) as mock:
                    result = reviewer.run()

                mock.assert_not_called()
                self.assertEqual(
                    result["summary"]["status"], "failed"
                )
                self.assertIsNone(result["security_score"])


if __name__ == "__main__":
    unittest.main()
