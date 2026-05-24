# tool-secret-scrubber

[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/tool-secret-scrubber.svg)](https://pypi.org/project/tool-secret-scrubber/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Strip secrets from LLM tool args and outputs before they hit your logs.**

```python
from tool_secret_scrubber import scrub

safe = scrub({
    "tool": "send_email",
    "args": {
        "to": "alice@example.com",
        "auth_token": "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "body": "Authorization: Bearer eyJabc12345.eyJpayload.signature",
    },
})
# -> {"tool": "send_email", "args": {
#     "to": "alice@example.com",
#     "auth_token": "[REDACTED:auth_token]",
#     "body": "Authorization: [REDACTED:bearer]"
# }}
```

Catches by default:

| Pattern | Example |
|---|---|
| Anthropic keys | `sk-ant-api03-...` |
| OpenAI keys | `sk-...`, `sk-proj-...` |
| Google API keys | `AIza...` |
| Stripe keys | `sk_live_...`, `sk_test_...`, `rk_live_...` |
| GitHub tokens | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` |
| AWS access key IDs | `AKIA...`, `ASIA...` |
| JWTs | `eyJ...` |
| Bearer tokens | `Bearer <opaque>` |
| Slack tokens | `xox[abprs]-...` |

Plus a list of sensitive **field names** (`password`, `api_key`, `authorization`, `aws_secret_access_key`, `private_key`, ...) — values in those fields get redacted regardless of whether they look secret-y.

## Why

Most LLM observability libraries log tool args verbatim. That's fine until a tool gets an API key in its args and your log aggregator becomes a credential dump. `tool-secret-scrubber` is the function you wrap around your structured logger so you never have to find out which tool was the leaky one.

Zero dependencies. Walks dicts, lists, tuples; preserves shape; never mutates input.

## Install

```bash
pip install tool-secret-scrubber
```

## API

```python
from tool_secret_scrubber import scrub, Scrubber, Pattern, ScrubReport

# top-level convenience
safe = scrub(my_payload)

# customize
s = Scrubber(
    patterns=DEFAULT_PATTERNS + (Pattern.of("internal", r"INTL-[A-Z0-9]{6}"),),
    secret_key_names={"my_thing", "password"},
)
safe, report = s.scrub_with_report(payload)
print(report.redactions, report.by_pattern)
```

`scrub_with_report` returns `(scrubbed_value, ScrubReport)` so you can count how many redactions happened and feed that into a metric.

## Companion libraries

- [`agenttrace`](https://github.com/MukundaKatta/agenttrace) — wrap `on_attempt` with `scrub()` and your per-run trace is safe to ship.
- [`agentleash`](https://github.com/MukundaKatta/agentleash) — feed scrubbed tool args into the leash audit log.

## License

MIT
