"""Unit tests for scripts.convert."""

from __future__ import annotations

import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

from scripts import convert


class _FakeHTTPResponse:
    """Minimal context-manager mock for urllib.request.urlopen."""

    def __init__(self, body: bytes, content_type: str = "text/plain; charset=utf-8") -> None:
        self._body = body
        self.headers = {"Content-Type": content_type}

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class ParseListUrlsYamlTests(unittest.TestCase):
    """Test list_urls.yaml parsing across YAML styles and fallback parser."""

    def _assert_parses_all_styles(self) -> None:
        block_yaml = """
# comment
AI.list: |
  https://example.com/openai.list
  https://example.com/anthropic.list
  # nested comment
  https://example.com/openai.list  # duplicate + inline comment

rules/azure.list: |
  https://example.com/azure.list
"""
        self.assertEqual(
            convert.parse_list_urls_yaml(block_yaml),
            {
                "AI.list": [
                    "https://example.com/openai.list",
                    "https://example.com/anthropic.list",
                ],
                "rules/azure.list": ["https://example.com/azure.list"],
            },
        )

        sequence_yaml = """
aws.list:
  - https://example.com/aws-1.list
  - https://example.com/aws-2.list
"""
        self.assertEqual(
            convert.parse_list_urls_yaml(sequence_yaml),
            {
                "aws.list": [
                    "https://example.com/aws-1.list",
                    "https://example.com/aws-2.list",
                ]
            },
        )

        plain_multiline_yaml = """
google.list:
  https://example.com/g1.list
  https://example.com/g2.list
"""
        self.assertEqual(
            convert.parse_list_urls_yaml(plain_multiline_yaml),
            {
                "google.list": [
                    "https://example.com/g1.list",
                    "https://example.com/g2.list",
                ]
            },
        )

        folded_and_scalar_yaml = """
single.list: https://example.com/single.list
folded.list: >
  https://example.com/f1.list
  https://example.com/f2.list
"""
        self.assertEqual(
            convert.parse_list_urls_yaml(folded_and_scalar_yaml),
            {
                "single.list": ["https://example.com/single.list"],
                "folded.list": [
                    "https://example.com/f1.list",
                    "https://example.com/f2.list",
                ],
            },
        )

    def test_parse_all_styles_default_parser(self) -> None:
        self._assert_parses_all_styles()

    def test_parse_all_styles_stdlib_fallback(self) -> None:
        with mock.patch.object(convert, "yaml", None):
            self._assert_parses_all_styles()

    def test_rejects_unsafe_paths_and_invalid_urls(self) -> None:
        unsafe_configs = [
            "/etc/passwd: https://example.com/a.list\n",
            "../escape.list: https://example.com/a.list\n",
            "sub/../escape.list: https://example.com/a.list\n",
            ".git/config: https://example.com/a.list\n",
            "dir/: https://example.com/a.list\n",
            "win\\file.list: https://example.com/a.list\n",
            "empty.list:\n",
            "badurl.list: ftp://example.com/a.list\n",
            "local.list: ./relative/file.list\n",
            "",
        ]
        for cfg in unsafe_configs:
            with self.subTest(cfg=cfg):
                with self.assertRaises(ValueError):
                    convert.parse_list_urls_yaml(cfg)

            with self.subTest(cfg=cfg, fallback=True):
                with mock.patch.object(convert, "yaml", None):
                    with self.assertRaises(ValueError):
                        convert.parse_list_urls_yaml(cfg)

    def test_allow_local_permits_local_and_file_urls(self) -> None:
        cfg = """
local.list: |
  /tmp/sample.list
  file:///tmp/other.list
"""
        self.assertEqual(
            convert.parse_list_urls_yaml(cfg, allow_local=True),
            {"local.list": ["/tmp/sample.list", "file:///tmp/other.list"]},
        )


class ConvertEntryAndMergeTests(unittest.TestCase):
    """Test Mihomo rule conversion, merging, deduplication, and sorting."""

    def test_domain_and_ip_entries(self) -> None:
        cases = {
            "Example.COM": ("DOMAIN", "DOMAIN,example.com"),
            "+.OpenAI.com": ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX,openai.com"),
            "+.azure": ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX,azure"),
            "+.aws": ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX,aws"),
            ".Example.com": ("DOMAIN-WILDCARD", "DOMAIN-WILDCARD,*.example.com"),
            "*.Example.com": ("DOMAIN-WILDCARD", "DOMAIN-WILDCARD,*.example.com"),
            "a?.example*.com": ("DOMAIN-WILDCARD", "DOMAIN-WILDCARD,a?.example*.com"),
            "+.a*.example.com": ("DOMAIN-WILDCARD", "DOMAIN-WILDCARD,*.a*.example.com"),
            "192.168.1.5/24": ("IP-CIDR", "IP-CIDR,192.168.1.0/24,no-resolve"),
            "8.8.8.8": ("IP-CIDR", "IP-CIDR,8.8.8.8/32,no-resolve"),
            "2001:4860::/32": ("IP-CIDR6", "IP-CIDR6,2001:4860::/32,no-resolve"),
            "2001:4860::1": ("IP-CIDR6", "IP-CIDR6,2001:4860::1/128,no-resolve"),
            "example.org # inline comment": ("DOMAIN", "DOMAIN,example.org"),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(convert.convert_entry(raw), expected)

    def test_classical_rules_and_regex_preservation(self) -> None:
        cases = {
            "DOMAIN,Api.OpenAI.com": ("DOMAIN", "DOMAIN,api.openai.com"),
            "DOMAIN-SUFFIX,+.Claude.ai": ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX,claude.ai"),
            "DOMAIN-SUFFIX,.Chat.com": ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX,chat.com"),
            "DOMAIN-KEYWORD,OpenAI": ("DOMAIN-KEYWORD", "DOMAIN-KEYWORD,openai"),
            "DOMAIN-WILDCARD,*.OpenAI*.com": ("DOMAIN-WILDCARD", "DOMAIN-WILDCARD,*.openai*.com"),
            r"DOMAIN-REGEX,^ad[0-9]{1,3}\.#test\.com$": (
                "DOMAIN-REGEX",
                r"DOMAIN-REGEX,^ad[0-9]{1,3}\.#test\.com$",
            ),
            r"URL-REGEX,^https?://[^/]+/v[0-9]{1,2}/#frag": (
                "URL-REGEX",
                r"URL-REGEX,^https?://[^/]+/v[0-9]{1,2}/#frag",
            ),
            "USER-AGENT,MicroMessenger*": ("USER-AGENT", "USER-AGENT,MicroMessenger*"),
            "IP-CIDR,24.199.123.28/32,no-resolve": ("IP-CIDR", "IP-CIDR,24.199.123.28/32,no-resolve"),
            "IP-CIDR6,2404:6800::/32": ("IP-CIDR6", "IP-CIDR6,2404:6800::/32,no-resolve"),
            "IP-ASN,13335,no-resolve": ("IP-ASN", "IP-ASN,13335,no-resolve"),
            "GEOIP,cn": ("GEOIP", "GEOIP,CN"),
            "GEOIP,us,no-resolve": ("GEOIP", "GEOIP,US,no-resolve"),
            "DST-PORT,443": ("DEST-PORT", "DEST-PORT,443"),
            "DEST-PORT,80": ("DEST-PORT", "DEST-PORT,80"),
            "PROTOCOL,UDP": ("PROTOCOL", "PROTOCOL,UDP"),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(convert.convert_entry(raw), expected)

    def test_unsupported_classical_rules_logged_and_skipped(self) -> None:
        for raw in ("PROCESS-NAME,curl", "GEOSITE,cn", "RULE-SET,apple", "MATCH,DIRECT"):
            with self.assertLogs(convert.logger, level="WARNING"):
                self.assertIsNone(convert.convert_entry(raw))

    def test_yaml_rule_provider_payload_and_rules(self) -> None:
        yaml_payload = """\ufeff# header
payload:
  - '+.google.com' # inline comment
  - 'api.google.com'
  - '10.0.0.0/8'
"""
        self.assertEqual(
            convert.extract_mihomo_entries(yaml_payload),
            ["+.google.com", "api.google.com", "10.0.0.0/8"],
        )
        with mock.patch.object(convert, "yaml", None):
            self.assertEqual(
                convert.extract_mihomo_entries(yaml_payload),
                ["+.google.com", "api.google.com", "10.0.0.0/8"],
            )

        rules_payload = "rules:\n  - DOMAIN-SUFFIX,example.com\n"
        self.assertEqual(convert.extract_mihomo_entries(rules_payload), ["DOMAIN-SUFFIX,example.com"])

    def test_html_payload_rejected(self) -> None:
        for html in ("<!DOCTYPE html><html></html>", "<html><body>404</body></html>"):
            with self.assertRaises(ValueError):
                convert.extract_mihomo_entries(html)

    def test_merge_dedup_numeric_ip_sort_and_deterministic_output(self) -> None:
        src1 = "\ufeff# list 1\nb.example.com\n+.z.com\n10.0.0.0/8\n2.0.0.0/8\n2607:f8b0::/32\n"
        src2 = "a.example.com\nb.example.com\n+.a.com\n2001:4860::/32\nPROCESS-NAME,skipme\n"
        sources = ["https://example.com/1.list", "https://example.com/2.list"]

        out1, stats = convert.convert_mihomo_texts([src1, src2], "merged.list", sources)
        out2, _ = convert.convert_mihomo_texts([src1, src2], "merged.list", sources)

        self.assertEqual(out1, out2)
        self.assertNotIn("\r", out1)
        self.assertTrue(out1.endswith("\n"))
        self.assertEqual(stats.total_rules, 8)
        self.assertEqual(stats.skipped_lines, 1)

        rule_lines = [ln for ln in out1.splitlines() if ln and not ln.startswith("#")]
        self.assertEqual(
            rule_lines,
            [
                "DOMAIN,a.example.com",
                "DOMAIN,b.example.com",
                "DOMAIN-SUFFIX,a.com",
                "DOMAIN-SUFFIX,z.com",
                "IP-CIDR,2.0.0.0/8,no-resolve",
                "IP-CIDR,10.0.0.0/8,no-resolve",
                "IP-CIDR6,2001:4860::/32,no-resolve",
                "IP-CIDR6,2607:f8b0::/32,no-resolve",
            ],
        )

    def test_empty_output_raises(self) -> None:
        with self.assertRaises(ValueError):
            convert.convert_mihomo_texts(["# only comments\n\n"], "empty.list", ["https://example.com/e.list"])

    def test_geoip_case_a_and_case_b_produce_identical_shadowrocket_output(self) -> None:
        case_a = "\n".join(
            [
                "8.8.4.4/32",
                "8.8.8.8/32",
                "2001:4860::/32",
            ]
        )
        case_b = "\n".join(
            [
                "IP-CIDR,8.8.4.4/32",
                "IP-CIDR,8.8.8.8/32,PROXY",
                "IP-CIDR,2001:4860::/32",
                "IP-CIDR6,2001:4860::/32,DIRECT,no-resolve",
            ]
        )
        out_a, stats_a = convert.convert_mihomo_texts([case_a], "google.list", ["case_a"], include_header=False)
        out_b, stats_b = convert.convert_mihomo_texts([case_b], "google.list", ["case_b"], include_header=False)

        self.assertEqual(out_a, out_b)
        self.assertEqual(stats_a.skipped_lines, 0)
        self.assertEqual(stats_b.skipped_lines, 0)
        self.assertEqual(
            out_a.splitlines(),
            [
                "IP-CIDR,8.8.4.4/32,no-resolve",
                "IP-CIDR,8.8.8.8/32,no-resolve",
                "IP-CIDR6,2001:4860::/32,no-resolve",
            ],
        )

    def test_classical_rules_strip_policy_actions(self) -> None:
        cases = {
            "DOMAIN,Api.OpenAI.com,PROXY": ("DOMAIN", "DOMAIN,api.openai.com"),
            "DOMAIN-SUFFIX,openai.com,DIRECT": ("DOMAIN-SUFFIX", "DOMAIN-SUFFIX,openai.com"),
            "DOMAIN-KEYWORD,ChatGPT,PROXY": ("DOMAIN-KEYWORD", "DOMAIN-KEYWORD,chatgpt"),
            "IP-CIDR,1.2.3.0/24,PROXY,no-resolve": ("IP-CIDR", "IP-CIDR,1.2.3.0/24,no-resolve"),
            "IP-CIDR6,2001:4860::/32,DIRECT": ("IP-CIDR6", "IP-CIDR6,2001:4860::/32,no-resolve"),
            "USER-AGENT,MicroMessenger*,PROXY": ("USER-AGENT", "USER-AGENT,MicroMessenger*"),
            r"DOMAIN-REGEX,^a{1,3}\.com$,REJECT": ("DOMAIN-REGEX", r"DOMAIN-REGEX,^a{1,3}\.com$"),
            r"URL-REGEX,^https://example\.com/#api,PROXY": (
                "URL-REGEX",
                r"URL-REGEX,^https://example\.com/#api",
            ),
            "GEOIP,CN,DIRECT": ("GEOIP", "GEOIP,CN"),
            "DST-PORT,443,PROXY": ("DEST-PORT", "DEST-PORT,443"),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(convert.convert_entry(raw), expected)


class DownloadAndProcessTests(unittest.TestCase):
    """Test download retry logic, error handling, and process_config atomicity."""

    def test_download_retries_on_5xx_then_succeeds(self) -> None:
        err_503 = urllib.error.HTTPError(
            url="https://example.com/a.list",
            code=503,
            msg="Service Unavailable",
            hdrs=None,
            fp=io.BytesIO(b""),
        )
        sleep_calls: list[float] = []
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=[err_503, _FakeHTTPResponse(b"\xef\xbb\xbf+.example.com\n")],
        ):
            text = convert.download_url(
                "https://example.com/a.list",
                retries=3,
                sleep_fn=sleep_calls.append,
            )
        self.assertEqual(text, "+.example.com\n")
        self.assertEqual(sleep_calls, [1.0])

    def test_download_fails_immediately_on_404(self) -> None:
        err_404 = urllib.error.HTTPError(
            url="https://example.com/missing.list",
            code=404,
            msg="Not Found",
            hdrs=None,
            fp=io.BytesIO(b""),
        )
        sleep_calls: list[float] = []
        with mock.patch("urllib.request.urlopen", side_effect=err_404) as mocked_open:
            with self.assertRaises(RuntimeError):
                convert.download_url(
                    "https://example.com/missing.list",
                    retries=3,
                    sleep_fn=sleep_calls.append,
                )
        self.assertEqual(mocked_open.call_count, 1)
        self.assertEqual(sleep_calls, [])

    def test_download_rejects_html_content_type(self) -> None:
        with mock.patch(
            "urllib.request.urlopen",
            return_value=_FakeHTTPResponse(b"<html>hello</html>", content_type="text/html; charset=utf-8"),
        ):
            with self.assertRaises(ValueError):
                convert.download_url("https://github.com/user/repo/blob/main/foo.list")

    def test_process_config_atomic_on_failure_and_caches_shared_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_path = tmp / "list_urls.yaml"
            out_dir = tmp / "out"
            cfg_path.write_text(
                "a.list: |\n  https://example.com/shared.list\n"
                "b.list: |\n  https://example.com/shared.list\n  https://example.com/bad.list\n",
                encoding="utf-8",
            )

            err_404 = urllib.error.HTTPError(
                url="https://example.com/bad.list",
                code=404,
                msg="Not Found",
                hdrs=None,
                fp=io.BytesIO(b""),
            )
            with mock.patch(
                "urllib.request.urlopen",
                side_effect=[_FakeHTTPResponse(b"+.example.com\n"), err_404],
            ):
                with self.assertRaises(RuntimeError):
                    convert.process_config(cfg_path, out_dir)

            # output_dir must not be written when any target fails
            self.assertFalse(out_dir.exists())

            # Now succeed with caching verified (shared.list downloaded only once)
            cfg_path.write_text(
                "a.list: |\n  https://example.com/shared.list\n"
                "sub/b.list: |\n  https://example.com/shared.list\n",
                encoding="utf-8",
            )
            with mock.patch(
                "urllib.request.urlopen",
                return_value=_FakeHTTPResponse(b"+.example.com\n"),
            ) as mocked_open:
                stats = convert.process_config(cfg_path, out_dir)

            self.assertEqual(mocked_open.call_count, 1)
            self.assertEqual(len(stats), 2)
            self.assertTrue((out_dir / "a.list").is_file())
            self.assertTrue((out_dir / "sub" / "b.list").is_file())
            md = convert.format_summary_markdown(stats)
            self.assertIn("`a.list`", md)
            self.assertIn("`sub/b.list`", md)


class FixtureIntegrationTests(unittest.TestCase):
    """Integration tests against all 7 first-round uploaded sample files in tests/fixtures/."""

    FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
    ALLOWED_PREFIXES = tuple(f"{rule_type}," for rule_type in convert.RULE_TYPE_ORDER)

    def _assert_valid_shadowrocket_lines(self, rendered: str) -> list[str]:
        rule_lines = [ln for ln in rendered.splitlines() if ln and not ln.startswith("#")]
        self.assertTrue(rule_lines)
        for line in rule_lines:
            self.assertTrue(line.startswith(self.ALLOWED_PREFIXES), f"Invalid Shadowrocket prefix: {line!r}")
            for policy in (",PROXY", ",DIRECT", ",REJECT"):
                self.assertFalse(line.upper().endswith(policy), f"Policy leaked into output: {line!r}")
        return rule_lines

    def test_individual_mihomo_fixtures(self) -> None:
        expected = {
            "azure.list": (154, {"DOMAIN": 4, "DOMAIN-SUFFIX": 150}),
            "openai.list": (24, {"DOMAIN": 10, "DOMAIN-SUFFIX": 14}),
            "anthropic.list": (21, {"DOMAIN": 3, "DOMAIN-SUFFIX": 18}),
            "category-ai-!cn.list": (219, {"DOMAIN": 37, "DOMAIN-SUFFIX": 182}),
            "aws.list": (77, {"DOMAIN-SUFFIX": 77}),
            "google.list": (6915, {"IP-CIDR": 3023, "IP-CIDR6": 3892}),
        }
        for filename, (total, counts) in expected.items():
            with self.subTest(filename=filename):
                content = (self.FIXTURES_DIR / filename).read_text(encoding="utf-8")
                rendered, stats = convert.convert_mihomo_texts([content], filename, [filename])
                self.assertEqual(stats.skipped_lines, 0)
                self.assertEqual(stats.total_rules, total)
                self.assertEqual(stats.counts_by_type, counts)
                self._assert_valid_shadowrocket_lines(rendered)

    def test_merged_ai_fixture_and_shadowrocket_ai_roundtrip(self) -> None:
        ai_sources = ["openai.list", "anthropic.list", "category-ai-!cn.list"]
        texts = [(self.FIXTURES_DIR / name).read_text(encoding="utf-8") for name in ai_sources]
        rendered, stats = convert.convert_mihomo_texts(texts, "AI.list", ai_sources)
        self.assertEqual(stats.skipped_lines, 0)
        self.assertEqual(stats.total_rules, 219)
        self._assert_valid_shadowrocket_lines(rendered)

        # Shadowrocket AI.list fixture round-trip: preserves DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR
        sr_ai = (self.FIXTURES_DIR / "AI.list").read_text(encoding="utf-8")
        sr_rendered, sr_stats = convert.convert_mihomo_texts([sr_ai], "AI.list", ["AI.list"])
        self.assertEqual(sr_stats.skipped_lines, 0)
        self.assertEqual(
            set(sr_stats.counts_by_type.keys()),
            {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR"},
        )
        rules = self._assert_valid_shadowrocket_lines(sr_rendered)
        self.assertIn("DOMAIN,guzzoni.apple.com", rules)
        self.assertIn("DOMAIN-SUFFIX,openai.com", rules)
        self.assertIn("DOMAIN-KEYWORD,claude", rules)
        self.assertIn("IP-CIDR,24.199.123.28/32,no-resolve", rules)

    def test_google_fixture_case_a_equals_case_b_subset(self) -> None:
        raw_lines = [
            ln.strip()
            for ln in (self.FIXTURES_DIR / "google.list").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        v4_subset = [ln for ln in raw_lines if ":" not in ln][:25]
        v6_subset = [ln for ln in raw_lines if ":" in ln][:25]
        case_a_text = "\n".join(v4_subset + v6_subset)
        case_b_text = "\n".join(f"IP-CIDR,{cidr}" for cidr in (v4_subset + v6_subset))

        out_a, stats_a = convert.convert_mihomo_texts([case_a_text], "google.list", ["a"], include_header=False)
        out_b, stats_b = convert.convert_mihomo_texts([case_b_text], "google.list", ["b"], include_header=False)
        self.assertEqual(out_a, out_b)
        self.assertEqual(stats_a.counts_by_type, {"IP-CIDR": 25, "IP-CIDR6": 25})
        self.assertEqual(stats_b.counts_by_type, {"IP-CIDR": 25, "IP-CIDR6": 25})

    def test_local_test_urls_yaml_process_config(self) -> None:
        cfg_path = Path(__file__).resolve().parent / "local_test_urls.yaml"
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "out"
            all_stats = convert.process_config(cfg_path, out_dir, allow_local=True)
            self.assertEqual(len(all_stats), 8)
            for stats in all_stats:
                self.assertEqual(stats.skipped_lines, 0)
                self.assertTrue((out_dir / stats.target).is_file())


if __name__ == "__main__":
    unittest.main()
