#!/usr/bin/env python3
"""Convert Mihomo rule lists configured in list_urls.yaml to Shadowrocket format."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import ipaddress
import logging
from pathlib import Path, PurePosixPath
import re
import sys
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

try:
    import yaml  # type: ignore
except ModuleNotFoundError:  # pragma: no cover - exercised when PyYAML is absent
    yaml = None

logger = logging.getLogger("mihomo_to_shadowrocket")

USER_AGENT = "mihomo-to-shadowrocket/1.0"

RULE_TYPE_ORDER: tuple[str, ...] = (
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
    "URL-REGEX",
    "USER-AGENT",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "GEOIP",
    "DEST-PORT",
    "PROTOCOL",
)

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
_YAML_PROVIDER_HEAD_RE = re.compile(r"^(payload|rules)\s*:", re.IGNORECASE)
_TOP_LEVEL_KEY_RE = re.compile(r"""^(['"]?)(.+?)\1\s*:\s*(.*)$""")
_HTML_HEAD_RE = re.compile(r"^(?:<!doctype\s+html|<html\b)", re.IGNORECASE)
_TRAILING_POLICY_RE = re.compile(
    r",\s*(?:PROXY|DIRECT|REJECT(?:-TINYGIF|-DROP|-NO-DROP)?)\s*$",
    re.IGNORECASE,
)


@dataclass
class ConversionStats:
    """Statistics collected while converting one target list."""

    target: str
    sources: list[str]
    total_rules: int = 0
    skipped_lines: int = 0
    counts_by_type: dict[str, int] = field(default_factory=dict)


def _unquote(value: str) -> str:
    """Strip matching surrounding single or double quotes if present."""
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1].strip()
    return stripped


def _strip_inline_comment(line: str) -> str:
    """Remove trailing `# ...` comments separated by whitespace."""
    return re.split(r"\s+#", line, maxsplit=1)[0].strip()


def _validate_output_key(raw_key: str) -> str:
    """Validate and normalize an output relative file path from list_urls.yaml."""
    if not isinstance(raw_key, str):
        raise ValueError(f"Output filename key must be a string, got {type(raw_key).__name__}")

    key = raw_key.strip()
    if not key:
        raise ValueError("Output filename key must not be empty")
    if "\\" in key:
        raise ValueError(f"Invalid output path {raw_key!r}: backslashes are not allowed")
    if key.startswith("/") or key.endswith("/"):
        raise ValueError(f"Invalid output path {raw_key!r}: must be a relative file path")

    parts = key.split("/")
    for part in parts:
        if not part or part in (".", "..") or part.lower() == ".git":
            raise ValueError(f"Unsafe output path {raw_key!r}")

    return PurePosixPath(*parts).as_posix()


def _validate_source_url(raw_token: str, allow_local: bool = False) -> str:
    """Validate a source URL (or local path when allow_local is True)."""
    token = _unquote(raw_token)
    parsed = urllib.parse.urlsplit(token)
    scheme = parsed.scheme.lower()

    if scheme in ("http", "https"):
        if not parsed.netloc:
            raise ValueError(f"Invalid HTTP(S) URL (missing host): {token!r}")
        return token

    if allow_local:
        if scheme == "file":
            if not parsed.path:
                raise ValueError(f"Invalid file:// URL: {token!r}")
            return token
        if not scheme:
            return token

    raise ValueError(
        f"Invalid source URL {token!r}: only http:// and https:// URLs are allowed"
    )


def _extract_urls_from_text_lines(lines: list[str], allow_local: bool) -> list[str]:
    """Extract and validate URLs from raw lines (one URL per line)."""
    urls: list[str] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cleaned = _strip_inline_comment(line)
        if not cleaned:
            continue
        for token in cleaned.split():
            urls.append(_validate_source_url(token, allow_local=allow_local))
    return urls


def _extract_urls_from_yaml_value(raw_value: Any, allow_local: bool) -> list[str]:
    """Extract URLs from any supported YAML value representation."""
    if raw_value is None:
        return []
    if isinstance(raw_value, str):
        return _extract_urls_from_text_lines(raw_value.splitlines(), allow_local=allow_local)
    if isinstance(raw_value, list):
        urls: list[str] = []
        for item in raw_value:
            if not isinstance(item, str):
                raise ValueError(f"URL entry must be a string, got {type(item).__name__}")
            urls.extend(_extract_urls_from_text_lines(item.splitlines(), allow_local=allow_local))
        return urls
    raise ValueError(f"Unsupported YAML value type {type(raw_value).__name__} for URL list")


def _fallback_parse_list_urls_yaml(text: str) -> dict[str, list[str]]:
    """Minimal stdlib YAML mapping parser for key -> URL lines when PyYAML is absent."""
    mapping: dict[str, list[str]] = {}
    current_key: str | None = None
    lines = text.splitlines()
    idx = 0

    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()

        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            idx += 1
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            match = _TOP_LEVEL_KEY_RE.match(stripped)
            if not match:
                raise ValueError(f"Invalid YAML syntax at line {idx + 1}: {raw_line!r}")
            key = match.group(2).strip()
            rest = match.group(3).strip()
            if key in mapping:
                raise ValueError(f"Duplicate key in YAML: {key!r}")
            mapping[key] = []
            current_key = key

            if rest and not rest.startswith("#"):
                # Handle block scalar indicators like |, |-, |+, >, >-, >+
                indicator = _strip_inline_comment(rest)
                if indicator in ("|", "|-", "|+", ">", ">-", ">+"):
                    idx += 1
                    continue
                if indicator.startswith("[") and indicator.endswith("]"):
                    inner = indicator[1:-1].strip()
                    if inner:
                        for part in inner.split(","):
                            item = part.strip()
                            if item:
                                mapping[key].append(item)
                else:
                    mapping[key].append(indicator)
            idx += 1
            continue

        if current_key is None:
            raise ValueError(f"Unexpected indented content at line {idx + 1}: {raw_line!r}")

        if stripped.startswith("- "):
            item = stripped[2:].strip()
            if item:
                mapping[current_key].append(item)
        elif stripped == "-":
            pass
        else:
            mapping[current_key].append(stripped)
        idx += 1

    return mapping


def parse_list_urls_yaml(text: str, allow_local: bool = False) -> dict[str, list[str]]:
    """Parse list_urls.yaml into a mapping of normalized output path -> deduplicated URLs."""
    cleaned = text.lstrip("\ufeff")
    if not cleaned.strip():
        raise ValueError("list_urls.yaml is empty")

    if yaml is not None:
        raw_data = yaml.safe_load(cleaned)
        if raw_data is None:
            raise ValueError("list_urls.yaml is empty")
        if not isinstance(raw_data, dict):
            raise ValueError("list_urls.yaml top level must be a YAML mapping (key: urls)")
    else:
        raw_data = _fallback_parse_list_urls_yaml(cleaned)

    if not raw_data:
        raise ValueError("list_urls.yaml contains no entries")

    parsed: dict[str, list[str]] = {}
    for raw_key, raw_value in raw_data.items():
        key = _validate_output_key(raw_key)
        if key in parsed:
            raise ValueError(f"Duplicate normalized output path in list_urls.yaml: {key!r}")

        urls = _extract_urls_from_yaml_value(raw_value, allow_local=allow_local)
        deduped = list(dict.fromkeys(urls))
        if not deduped:
            raise ValueError(f"No valid URLs configured for output file {key!r}")
        parsed[key] = deduped

    return parsed


def _extract_yaml_rule_provider(text: str) -> list[str]:
    """Extract string rule entries from a Mihomo YAML rule-provider (`payload:` / `rules:`)."""
    if yaml is not None:
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise ValueError("Invalid Mihomo YAML rule-provider: root is not a mapping")
        entries = data.get("payload")
        if entries is None:
            entries = data.get("rules")
        if entries is None:
            return []
        if not isinstance(entries, list):
            raise ValueError("Invalid Mihomo YAML rule-provider: payload/rules must be a list")
        return [str(item) for item in entries if item is not None]

    # Stdlib fallback for simple `- entry` lists under `payload:` / `rules:`
    entries: list[str] = []
    in_section = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        if _YAML_PROVIDER_HEAD_RE.match(stripped) and (len(raw_line) - len(raw_line.lstrip(" ")) == 0):
            in_section = True
            continue
        if in_section:
            if len(raw_line) - len(raw_line.lstrip(" ")) == 0 and ":" in stripped and not stripped.startswith("-"):
                in_section = False
                continue
            if stripped.startswith("- "):
                item = stripped[2:].strip()
                if item and item[0] in ("'", '"'):
                    quote = item[0]
                    end_idx = item.find(quote, 1)
                    if end_idx != -1:
                        entries.append(item[1:end_idx].strip())
                        continue
                entries.append(_unquote(_strip_inline_comment(item)))
    return entries


def extract_mihomo_entries(content: str) -> list[str]:
    """Parse downloaded Mihomo content (plain .list text or YAML rule-provider) into raw lines."""
    cleaned = content.lstrip("\ufeff")
    lines = cleaned.splitlines()

    first_non_empty = next((ln.strip() for ln in lines if ln.strip()), "")
    if first_non_empty and _HTML_HEAD_RE.match(first_non_empty):
        raise ValueError(
            "Downloaded content looks like HTML rather than a Mihomo rule list. "
            "Check that the URL points to raw file content (e.g. raw.githubusercontent.com)."
        )

    first_active = next(
        (ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#") and ln.strip() != "---"),
        "",
    )
    if first_active and _YAML_PROVIDER_HEAD_RE.match(first_active):
        return _extract_yaml_rule_provider(cleaned)

    return lines


def _is_valid_domain_token(token: str, allow_wildcard: bool = False) -> bool:
    """Return True if token is a plausible domain or domain-wildcard pattern."""
    if not token:
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in token):
        return False
    forbidden = {"/", ":", "<", ">", '"', "'", "\\", ",", ";", "#", "@"}
    if any(ch in forbidden for ch in token):
        return False
    if not allow_wildcard and ("*" in token or "?" in token):
        return False
    if token.startswith(".") or token.endswith(".") or ".." in token:
        return False
    return True


def _convert_classical_rule(entry: str) -> tuple[str, str] | None:
    """Convert a Mihomo classical comma-separated rule into a Shadowrocket rule."""
    rule_type_raw, rest = entry.split(",", 1)
    rule_type = rule_type_raw.strip().upper()
    rest_stripped = rest.strip()

    if not rest_stripped:
        logger.warning("Skipping empty classical rule: %s", entry)
        return None

    if rule_type in ("DOMAIN-REGEX", "URL-REGEX"):
        pattern = _TRAILING_POLICY_RE.sub("", rest_stripped).strip()
        if not pattern:
            logger.warning("Skipping empty %s rule: %s", rule_type, entry)
            return None
        return (rule_type, f"{rule_type},{pattern}")

    parts = [part.strip() for part in rest_stripped.split(",")]
    value = _unquote(_strip_inline_comment(parts[0]))
    if not value:
        logger.warning("Skipping malformed classical rule %r", entry)
        return None

    if rule_type == "USER-AGENT":
        return ("USER-AGENT", f"USER-AGENT,{value}")

    if rule_type == "DOMAIN":
        dom = value.lower()
        if not _is_valid_domain_token(dom, allow_wildcard=False):
            logger.warning("Skipping invalid DOMAIN rule %r", entry)
            return None
        return ("DOMAIN", f"DOMAIN,{dom}")

    if rule_type == "DOMAIN-SUFFIX":
        dom = value.lower()
        if dom.startswith("+."):
            dom = dom[2:]
        elif dom.startswith("."):
            dom = dom[1:]
        if not _is_valid_domain_token(dom, allow_wildcard=False):
            logger.warning("Skipping invalid DOMAIN-SUFFIX rule %r", entry)
            return None
        return ("DOMAIN-SUFFIX", f"DOMAIN-SUFFIX,{dom}")

    if rule_type == "DOMAIN-KEYWORD":
        kw = value.lower()
        if any(ch.isspace() for ch in kw):
            logger.warning("Skipping invalid DOMAIN-KEYWORD rule %r", entry)
            return None
        return ("DOMAIN-KEYWORD", f"DOMAIN-KEYWORD,{kw}")

    if rule_type == "DOMAIN-WILDCARD":
        pat = value.lower()
        if not _is_valid_domain_token(pat, allow_wildcard=True):
            logger.warning("Skipping invalid DOMAIN-WILDCARD rule %r", entry)
            return None
        return ("DOMAIN-WILDCARD", f"DOMAIN-WILDCARD,{pat}")

    if rule_type in ("IP-CIDR", "IP-CIDR6"):
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            logger.warning("Skipping invalid %s rule %r", rule_type, entry)
            return None
        if net.version == 4:
            return ("IP-CIDR", f"IP-CIDR,{net},no-resolve")
        return ("IP-CIDR6", f"IP-CIDR6,{net},no-resolve")

    if rule_type == "IP-ASN":
        return ("IP-ASN", f"IP-ASN,{value},no-resolve")

    if rule_type == "GEOIP":
        extra_flags = [_unquote(_strip_inline_comment(p)).lower() for p in parts[1:]]
        suffix = ",no-resolve" if "no-resolve" in extra_flags else ""
        return ("GEOIP", f"GEOIP,{value.upper()}{suffix}")

    if rule_type in ("DST-PORT", "DEST-PORT"):
        return ("DEST-PORT", f"DEST-PORT,{value}")

    if rule_type == "PROTOCOL":
        return ("PROTOCOL", f"PROTOCOL,{value}")

    logger.warning("Skipping unsupported Mihomo classical rule type %r: %s", rule_type, entry)
    return None


def convert_entry(raw_entry: str) -> tuple[str, str] | None:
    """Convert a single Mihomo rule entry into `(shadowrocket_rule_type, formatted_line)`."""
    entry = raw_entry.strip()
    if not entry or entry.startswith("#") or entry.startswith("//") or entry.startswith(";"):
        return None

    entry = _unquote(entry)
    if not entry or entry.startswith("#") or entry.startswith("//") or entry.startswith(";"):
        return None

    if "," in entry:
        return _convert_classical_rule(entry)

    entry = _strip_inline_comment(entry)
    if not entry:
        return None

    # IP or CIDR (IPv4 or IPv6)
    if "/" in entry or ":" in entry or _IPV4_RE.match(entry):
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            logger.warning("Skipping invalid IP/CIDR entry: %r", raw_entry.strip())
            return None
        if net.version == 4:
            return ("IP-CIDR", f"IP-CIDR,{net},no-resolve")
        return ("IP-CIDR6", f"IP-CIDR6,{net},no-resolve")

    # Mihomo domain rule syntax
    lowered = entry.lower()
    if lowered.startswith("+."):
        dom = lowered[2:]
        if not _is_valid_domain_token(dom, allow_wildcard=True):
            logger.warning("Skipping invalid +.domain entry: %r", raw_entry.strip())
            return None
        if "*" in dom or "?" in dom:
            return ("DOMAIN-WILDCARD", f"DOMAIN-WILDCARD,*.{dom}")
        return ("DOMAIN-SUFFIX", f"DOMAIN-SUFFIX,{dom}")

    if lowered.startswith("."):
        dom = lowered[1:]
        if not _is_valid_domain_token(dom, allow_wildcard=True):
            logger.warning("Skipping invalid .domain entry: %r", raw_entry.strip())
            return None
        return ("DOMAIN-WILDCARD", f"DOMAIN-WILDCARD,*.{dom}")

    if "*" in lowered or "?" in lowered:
        if not _is_valid_domain_token(lowered, allow_wildcard=True):
            logger.warning("Skipping invalid wildcard domain entry: %r", raw_entry.strip())
            return None
        return ("DOMAIN-WILDCARD", f"DOMAIN-WILDCARD,{lowered}")

    if _is_valid_domain_token(lowered, allow_wildcard=False):
        return ("DOMAIN", f"DOMAIN,{lowered}")

    logger.warning("Skipping unrecognized Mihomo entry: %r", raw_entry.strip())
    return None


def _sort_bucket(rule_type: str, rules: set[str]) -> list[str]:
    """Sort rules deterministically within a Shadowrocket rule-type bucket."""
    if rule_type == "IP-CIDR":
        return sorted(rules, key=lambda r: ipaddress.IPv4Network(r.split(",", 2)[1]))
    if rule_type == "IP-CIDR6":
        return sorted(rules, key=lambda r: ipaddress.IPv6Network(r.split(",", 2)[1]))
    return sorted(rules)


def convert_mihomo_texts(
    texts: list[str],
    target_name: str,
    sources: list[str],
    include_header: bool = True,
) -> tuple[str, ConversionStats]:
    """Convert and merge one or more Mihomo text payloads into Shadowrocket list content."""
    buckets: dict[str, set[str]] = {rule_type: set() for rule_type in RULE_TYPE_ORDER}
    skipped_lines = 0

    for text in texts:
        for raw_entry in extract_mihomo_entries(text):
            stripped = raw_entry.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//") or stripped.startswith(";"):
                continue
            converted = convert_entry(raw_entry)
            if converted is None:
                skipped_lines += 1
                continue
            rule_type, formatted_rule = converted
            buckets[rule_type].add(formatted_rule)

    ordered_lines: list[str] = []
    counts_by_type: dict[str, int] = {}
    for rule_type in RULE_TYPE_ORDER:
        bucket = buckets[rule_type]
        if not bucket:
            continue
        sorted_rules = _sort_bucket(rule_type, bucket)
        counts_by_type[rule_type] = len(sorted_rules)
        ordered_lines.extend(sorted_rules)

    total_rules = len(ordered_lines)
    if total_rules == 0:
        raise ValueError(f"Converted output for {target_name!r} contains 0 valid rules")

    stats = ConversionStats(
        target=target_name,
        sources=list(sources),
        total_rules=total_rules,
        skipped_lines=skipped_lines,
        counts_by_type=counts_by_type,
    )

    output_lines: list[str] = []
    if include_header:
        output_lines.append("# Shadowrocket rule list")
        output_lines.append("# Converted automatically from Mihomo format")
        output_lines.append(f"# Total rules: {total_rules}")
        output_lines.append("# Sources:")
        for src in sources:
            output_lines.append(f"#   - {src}")
        output_lines.append("")

    output_lines.extend(ordered_lines)
    return "\n".join(output_lines) + "\n", stats


def download_url(
    url: str,
    timeout: int = 30,
    retries: int = 3,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> str:
    """Download a URL as UTF-8 text, retrying transient errors with exponential backoff."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last_exc: Exception | None = None

    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                content_type = resp.headers.get("Content-Type", "")
                if "text/html" in content_type.lower():
                    raise ValueError(
                        f"URL {url!r} returned Content-Type {content_type!r}; "
                        "expected a plain text rule list (use raw.githubusercontent.com for GitHub files)."
                    )
                raw_bytes = resp.read()
                return raw_bytes.decode("utf-8-sig")
        except urllib.error.HTTPError as exc:
            if exc.code == 429 or 500 <= exc.code < 600:
                last_exc = exc
            else:
                raise RuntimeError(f"HTTP {exc.code} downloading {url!r}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc

        if attempt < retries:
            delay = float(2**attempt)
            logger.warning(
                "Download attempt %d/%d failed for %s (%s); retrying in %.0fs...",
                attempt + 1,
                retries + 1,
                url,
                last_exc,
                delay,
            )
            sleep_fn(delay)

    raise RuntimeError(f"Failed to download {url!r} after {retries + 1} attempts: {last_exc}")


def fetch_source(
    source: str,
    timeout: int = 30,
    retries: int = 3,
    allow_local: bool = False,
    base_dir: Path | None = None,
) -> str:
    """Fetch a source URL (or local file path when allow_local is True)."""
    parsed = urllib.parse.urlsplit(source)
    scheme = parsed.scheme.lower()
    if scheme in ("http", "https"):
        return download_url(source, timeout=timeout, retries=retries)

    if allow_local:
        if scheme == "file":
            local_path = Path(urllib.request.url2pathname(parsed.path))
        else:
            local_path = Path(source)
            if not local_path.is_absolute() and not local_path.exists() and base_dir is not None:
                candidate = base_dir / local_path
                if candidate.exists():
                    local_path = candidate
        return local_path.read_text(encoding="utf-8-sig")

    raise ValueError(f"Unsupported URL scheme in {source!r}")


def process_config(
    config_path: Path,
    output_dir: Path,
    timeout: int = 30,
    retries: int = 3,
    include_header: bool = True,
    allow_local: bool = False,
) -> list[ConversionStats]:
    """Read config_path, download & convert all targets in memory, then write to output_dir."""
    config_text = config_path.read_text(encoding="utf-8-sig")
    url_map = parse_list_urls_yaml(config_text, allow_local=allow_local)

    source_cache: dict[str, str] = {}
    rendered_outputs: dict[str, str] = {}
    all_stats: list[ConversionStats] = []

    for target_rel_path, sources in url_map.items():
        texts: list[str] = []
        for src in sources:
            if src not in source_cache:
                logger.info("Fetching %s ...", src)
                source_cache[src] = fetch_source(
                    src,
                    timeout=timeout,
                    retries=retries,
                    allow_local=allow_local,
                    base_dir=config_path.parent,
                )
            texts.append(source_cache[src])

        rendered_text, stats = convert_mihomo_texts(
            texts=texts,
            target_name=target_rel_path,
            sources=sources,
            include_header=include_header,
        )
        rendered_outputs[target_rel_path] = rendered_text
        all_stats.append(stats)

    # Write outputs only after every source has been downloaded and converted cleanly.
    output_dir.mkdir(parents=True, exist_ok=True)
    for target_rel_path, rendered_text in rendered_outputs.items():
        dest_path = output_dir / target_rel_path
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(rendered_text.encode("utf-8"))

    return all_stats


def format_summary_markdown(all_stats: list[ConversionStats]) -> str:
    """Render a Markdown summary table suitable for GitHub Actions step summaries."""
    lines = [
        "### Shadowrocket Rule Lists Summary",
        "",
        "| Output File | Total Rules | Breakdown | Skipped | Sources |",
        "| :--- | ---: | :--- | ---: | :--- |",
    ]
    for stats in all_stats:
        breakdown = ", ".join(f"{k}: {v}" for k, v in stats.counts_by_type.items())
        sources_md = "<br>".join(f"`{s}`" for s in stats.sources)
        lines.append(
            f"| `{stats.target}` | {stats.total_rules} | {breakdown} | "
            f"{stats.skipped_lines} | {sources_md} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Download Mihomo rule lists from list_urls.yaml and convert to Shadowrocket format."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("list_urls.yaml"),
        help="Path to list_urls.yaml (default: list_urls.yaml)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("output"),
        help="Output directory for converted Shadowrocket lists (default: output)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP request timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=3,
        help="Number of retries for transient download errors (default: 3)",
    )
    parser.add_argument(
        "--no-header",
        action="store_true",
        help="Omit deterministic metadata header comments from output files",
    )
    parser.add_argument(
        "--allow-local",
        action="store_true",
        help="Allow local file paths and file:// URLs in config (for offline testing)",
    )
    parser.add_argument(
        "--summary-file",
        type=Path,
        default=None,
        help="Optional Markdown file path to append conversion summary (e.g. $GITHUB_STEP_SUMMARY)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        all_stats = process_config(
            config_path=args.config,
            output_dir=args.output,
            timeout=args.timeout,
            retries=args.retries,
            include_header=not args.no_header,
            allow_local=args.allow_local,
        )
    except Exception as exc:
        logger.error("%s", exc)
        return 1

    for stats in all_stats:
        logger.info(
            "Converted %s -> %d rules (%s), %d skipped",
            stats.target,
            stats.total_rules,
            ", ".join(f"{k}={v}" for k, v in stats.counts_by_type.items()),
            stats.skipped_lines,
        )

    if args.summary_file is not None:
        args.summary_file.parent.mkdir(parents=True, exist_ok=True)
        with args.summary_file.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(format_summary_markdown(all_stats))

    return 0


if __name__ == "__main__":
    sys.exit(main())
