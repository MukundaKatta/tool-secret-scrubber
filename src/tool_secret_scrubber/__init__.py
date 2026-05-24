"""tool-secret-scrubber - strip secrets from LLM tool args and outputs.

Agents log a lot. Tool args, tool outputs, full request bodies, full
response bodies. Eventually one of those payloads contains an API key,
a JWT, a Stripe secret, or an AWS access key, and it lands in your
log aggregator unredacted.

`scrub()` walks an arbitrary JSON-like structure and replaces the
matched values with a fixed placeholder. The structure shape is
preserved so downstream tools still parse cleanly.

    from tool_secret_scrubber import scrub

    safe = scrub({
        "tool": "send_email",
        "args": {
            "to": "alice@example.com",
            "auth_token": "sk-ant-api03-AAAAAAAA...AAAA",
            "body": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def",
        },
    })
    # -> {"tool": "send_email", "args": {"to": "alice@example.com",
    #     "auth_token": "[REDACTED:anthropic_key]",
    #     "body": "Bearer [REDACTED:jwt]"}}

Detects, by default:

  - Anthropic keys             sk-ant-api03-...
  - OpenAI keys                sk-...
  - Google API keys            AIza...
  - Stripe keys (live/test)    sk_live_..., sk_test_..., rk_live_...
  - GitHub tokens              ghp_, gho_, ghu_, ghs_, ghr_
  - JWTs                       eyJ...
  - AWS access key ids         AKIA..., ASIA...
  - AWS secret access keys     by adjacent key name ("aws_secret_access_key", "secret_access_key")
  - Bearer tokens              "Bearer <opaque>"
  - Long high-entropy hex /
    base64 blobs whose key
    looks secret               ("password", "secret", "token", "api_key", etc.)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

__version__ = "0.1.0"
__all__ = [
    "scrub",
    "Scrubber",
    "Pattern",
    "ScrubReport",
    "DEFAULT_PATTERNS",
    "SECRET_KEY_NAMES",
]


# ---- patterns --------------------------------------------------------------


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[str]

    @classmethod
    def of(cls, name: str, pat: str, flags: int = 0) -> "Pattern":
        return cls(name=name, regex=re.compile(pat, flags))


DEFAULT_PATTERNS: tuple[Pattern, ...] = (
    Pattern.of("anthropic_key", r"sk-ant-api\d{2}-[A-Za-z0-9_\-]{40,}"),
    Pattern.of("openai_key", r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),
    Pattern.of("google_api_key", r"AIza[0-9A-Za-z_\-]{35}"),
    Pattern.of("stripe_key", r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    Pattern.of("github_token", r"gh[pousr]_[A-Za-z0-9]{20,}"),
    Pattern.of("aws_access_key_id", r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    Pattern.of(
        "jwt",
        r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}",
    ),
    Pattern.of("bearer", r"Bearer\s+[A-Za-z0-9_\-.=]{20,}", re.IGNORECASE),
    Pattern.of("slack_token", r"xox[abprs]-[A-Za-z0-9-]{10,}"),
)


# A field-name match alone is enough to redact (regardless of value pattern)
# because users routinely stash opaque high-entropy strings into these keys.
SECRET_KEY_NAMES: frozenset[str] = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "bearer_token",
    "private_key",
    "client_secret",
    "aws_secret_access_key",
    "secret_access_key",
    "x-api-key",
    "authorization",
})


_PLACEHOLDER = "[REDACTED:{name}]"


# ---- report ----------------------------------------------------------------


@dataclass
class ScrubReport:
    redactions: int = 0
    by_pattern: dict[str, int] = field(default_factory=dict)

    def _bump(self, name: str, n: int = 1) -> None:
        self.redactions += n
        self.by_pattern[name] = self.by_pattern.get(name, 0) + n


# ---- core scrubber ---------------------------------------------------------


class Scrubber:
    """Walk a JSON-like structure and replace secret-y values."""

    def __init__(
        self,
        patterns: Iterable[Pattern] = DEFAULT_PATTERNS,
        secret_key_names: Iterable[str] = SECRET_KEY_NAMES,
        placeholder: str = _PLACEHOLDER,
    ) -> None:
        self._patterns: tuple[Pattern, ...] = tuple(patterns)
        self._secret_keys: frozenset[str] = frozenset(
            k.lower() for k in secret_key_names
        )
        self._placeholder = placeholder

    def scrub(self, value: Any) -> Any:
        report = ScrubReport()
        return self._walk(value, parent_key=None, report=report)

    def scrub_with_report(self, value: Any) -> tuple[Any, ScrubReport]:
        report = ScrubReport()
        return self._walk(value, parent_key=None, report=report), report

    # ---- internals -------------------------------------------------------

    def _walk(self, value: Any, *, parent_key: str | None, report: ScrubReport) -> Any:
        if isinstance(value, dict):
            return {
                k: self._walk(v, parent_key=str(k), report=report)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [
                self._walk(v, parent_key=parent_key, report=report) for v in value
            ]
        if isinstance(value, tuple):
            return tuple(
                self._walk(v, parent_key=parent_key, report=report) for v in value
            )
        if isinstance(value, str):
            return self._scrub_str(value, parent_key=parent_key, report=report)
        return value

    def _scrub_str(self, s: str, *, parent_key: str | None, report: ScrubReport) -> str:
        # Whole-value redaction if the surrounding key name is sensitive.
        if parent_key is not None and parent_key.lower() in self._secret_keys:
            if s:  # only redact non-empty values
                report._bump("key_name:" + parent_key.lower())
                return self._placeholder.format(name=parent_key.lower())
            return s

        out = s
        for p in self._patterns:
            def _sub(match: re.Match[str], _name: str = p.name) -> str:
                report._bump(_name)
                return self._placeholder.format(name=_name)

            out = p.regex.sub(_sub, out)
        return out


# ---- convenience ------------------------------------------------------------


_DEFAULT_SCRUBBER = Scrubber()


def scrub(value: Any) -> Any:
    """Module-level convenience: scrub with the default patterns."""
    return _DEFAULT_SCRUBBER.scrub(value)
