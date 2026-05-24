"""Tests for tool_secret_scrubber.Scrubber."""

from __future__ import annotations

import pytest

from tool_secret_scrubber import (
    DEFAULT_PATTERNS,
    Pattern,
    ScrubReport,
    Scrubber,
    scrub,
)


# ---- pattern catches -------------------------------------------------------


def test_anthropic_key_is_redacted():
    s = "auth=sk-ant-api03-" + ("A" * 60) + " trailing"
    out = scrub(s)
    assert "sk-ant-api03" not in out
    assert "[REDACTED:anthropic_key]" in out
    assert out.endswith(" trailing")


def test_openai_key_is_redacted():
    s = "sk-proj-" + ("a" * 40)
    out = scrub(s)
    assert "sk-proj-" not in out
    assert "[REDACTED:openai_key]" in out


def test_google_api_key_is_redacted():
    s = "key=AIza" + ("A" * 35)
    out = scrub(s)
    assert "AIza" not in out
    assert "[REDACTED:google_api_key]" in out


def test_stripe_key_is_redacted():
    s = "tok=sk_live_" + ("x" * 24)
    out = scrub(s)
    assert "sk_live_" not in out
    assert "[REDACTED:stripe_key]" in out


def test_github_token_is_redacted():
    s = "ghp_" + ("Z" * 36)
    out = scrub(s)
    assert "ghp_" not in out
    assert "[REDACTED:github_token]" in out


def test_aws_access_key_id_is_redacted():
    s = "AKIA" + ("A" * 16)
    out = scrub(s)
    assert "AKIA" not in out
    assert "[REDACTED:aws_access_key_id]" in out


def test_jwt_is_redacted():
    s = "Authorization: eyJabc12345.eyJpayload99.signature123"
    out = scrub(s)
    assert "eyJ" not in out
    assert "[REDACTED:jwt]" in out


def test_bearer_token_is_redacted():
    s = "Authorization: Bearer " + ("a" * 30)
    out = scrub(s)
    assert "[REDACTED:bearer]" in out
    assert "a" * 30 not in out


def test_slack_token_is_redacted():
    # Synthetic shape, not a real token format — matches our regex without
    # tripping GitHub's Slack-token scanner on push.
    s = "xoxb-PLACEHOLDERPLACEHOLDER"
    out = scrub(s)
    assert "[REDACTED:slack_token]" in out


# ---- structural walking ---------------------------------------------------


def test_walks_nested_dict_and_list():
    payload = {
        "args": {
            "headers": [
                "Authorization: Bearer " + ("b" * 30),
                "X-Custom: harmless",
            ],
        },
        "result": "ok",
    }
    out = scrub(payload)
    assert "[REDACTED:bearer]" in out["args"]["headers"][0]
    assert out["args"]["headers"][1] == "X-Custom: harmless"
    assert out["result"] == "ok"


def test_walks_tuples_preserves_tuple_type():
    out = scrub(("sk-ant-api03-" + ("A" * 40), "ok"))
    assert isinstance(out, tuple)
    assert "[REDACTED" in out[0]
    assert out[1] == "ok"


def test_non_string_values_pass_through_unchanged():
    payload = {"n": 42, "f": 1.5, "b": True, "none": None}
    out = scrub(payload)
    assert out == payload


def test_does_not_mutate_input():
    payload = {"token": "sk-ant-api03-" + ("A" * 40)}
    snap = dict(payload)
    scrub(payload)
    assert payload == snap


# ---- key-name redaction ---------------------------------------------------


def test_key_name_password_redacts_value_even_if_innocent():
    out = scrub({"password": "hunter2"})
    assert out["password"].startswith("[REDACTED:")
    assert "hunter2" not in out["password"]


def test_key_name_authorization_redacts_value():
    out = scrub({"Authorization": "anything-goes"})
    assert out["Authorization"].startswith("[REDACTED:")


def test_key_name_match_is_case_insensitive():
    out = scrub({"API_KEY": "abc123"})
    assert out["API_KEY"].startswith("[REDACTED:")


def test_empty_secret_field_stays_empty():
    out = scrub({"password": ""})
    assert out["password"] == ""


# ---- reporting -------------------------------------------------------------


def test_scrub_with_report_counts_redactions():
    s = Scrubber()
    payload = {
        "a": "sk-ant-api03-" + ("A" * 40),
        "b": "Bearer " + ("z" * 30),
    }
    _, rpt = s.scrub_with_report(payload)
    assert isinstance(rpt, ScrubReport)
    assert rpt.redactions == 2
    assert rpt.by_pattern.get("anthropic_key") == 1
    assert rpt.by_pattern.get("bearer") == 1


# ---- custom patterns -------------------------------------------------------


def test_custom_pattern_extra_match():
    custom = (*DEFAULT_PATTERNS, Pattern.of("internal", r"INTL-[A-Z0-9]{6}"))
    s = Scrubber(patterns=custom)
    out = s.scrub("ref=INTL-ABC123 plus normal text")
    assert "[REDACTED:internal]" in out


def test_custom_secret_key_names():
    s = Scrubber(secret_key_names={"my_thing"})
    out = s.scrub({"my_thing": "value", "password": "still-leaks"})
    assert out["my_thing"].startswith("[REDACTED:")
    # password no longer in the configured set, so only pattern-based catch
    assert out["password"] == "still-leaks"
