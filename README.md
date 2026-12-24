# piiguard

[![CI](https://github.com/DM-WebSoft-LLP/piiguard/actions/workflows/ci.yml/badge.svg)](https://github.com/DM-WebSoft-LLP/piiguard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9--3.12-3776AB?style=flat&logo=python&logoColor=white)
![Zero deps](https://img.shields.io/badge/runtime%20deps-0-success?style=flat)
![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat)

> An AI Pod by **DMAI**, the AI studio at DM WebSoft LLP.

**Scrub PII before it reaches an LLM or your logs.** Every prompt you send to a model, and every trace you log, can carry a customer's email, phone, card or SSN off to a third party and into retention you do not control. piiguard finds that PII and takes it out, with a mode for every need, and it can put it back after the model answers so the model never sees the real values.

- 🔍 **Detects the types that matter** - emails, phone numbers, **Luhn-validated** credit cards (so random digit runs are not false-flagged), SSNs, IP and MAC addresses, IBANs and API keys, plus **your own patterns** (`extra=[("EMPLOYEE_ID", r"EMP\d{6}")]`).
- 🎭 **Four strategies** - `redact` (gone), `mask` (shape kept, value hidden), `token` (reversible), `hash` (stable pseudonym).
- 🔁 **Round-trip** - scrub to tokens, send to the LLM, then `restore()` the real values in its reply. The model never sees the PII.
- 📊 **Built-in detection eval** - detection rate and false-positive rate on a labeled set, so the coverage is measured, not assumed.
- ⚡ **Zero-key, zero-dependency** - pure Python standard library.

## Quickstart

```bash
pip install piiguard
```

```python
from piiguard import Scrubber

s = Scrubber()  # redact by default
s.scrub("Email me at john@acme.io or call +1 415-555-0132").text
# -> 'Email me at [EMAIL] or call [PHONE]'

# Reversible round-trip through an LLM:
s = Scrubber(mode="token")
res = s.scrub("Refund the card 4111 1111 1111 1111 for john@acme.io")
reply = call_llm(res.text)                 # the model sees [CREDIT_CARD_1], [EMAIL_1]
final = Scrubber.restore(reply, res.mapping)  # real values restored in the answer
```

See every mode with no setup:

```bash
piiguard demo
piiguard eval
echo "card 4111 1111 1111 1111, ssn 123-45-6789" | piiguard scrub --mode mask
```

## Modes

| Mode | `john@acme.io` becomes | Reversible |
|---|---|---|
| `redact` | `[EMAIL]` | no |
| `mask` | `j***@acme.io` | no |
| `token` | `[EMAIL_1]` | **yes** (`restore()`) |
| `hash` | `[EMAIL:3f9a]` | no (stable pseudonym) |

## Detection eval

```bash
piiguard eval
```
```
  samples            12   (7 with PII, 5 clean)
  detection rate     100.0%
  false-positive rate  0.0%
  accuracy           100.0%
```

The bundled set is small and public; the point is that the harness ships with the tool. Add your own samples (and every real miss) as permanent cases and run it in CI.

## Honest limits

This is a **pattern** detector, not a model. It catches structured PII well, but:

- **No names/addresses.** Free-form person names and street addresses need NER and are out of scope for a zero-dependency regex engine.
- **Formatting matters.** Detection keys off real-world formats; obfuscated or oddly spaced values can slip through, and PII sitting flush against unrelated digits (a phone number glued to a card with only a space between) can confuse the card boundary.
- **Validate for your jurisdiction.** SSN/IBAN/phone formats vary; tune the types you enable.

Use it as one layer of a privacy programme, not the whole of it. For GDPR/compliance obligations, pair it with proper data-handling controls and review.


## The suite

Part of DM WebSoft's **production-safety pods for AI**:

| Pod | What it does |
|---|---|
| 📌 [GroundRAG](https://github.com/DM-WebSoft-LLP/groundrag) | Grounded, cited RAG that refuses when the answer is not in your documents |
| 🛡️ [Quarantyne](https://github.com/DM-WebSoft-LLP/quarantyne) | A prompt-injection firewall for untrusted content |
| 🧾 [MCP Shield](https://github.com/DM-WebSoft-LLP/mcp-shield) | A governance gateway for MCP servers |
| ⚡ [lmbrake](https://github.com/DM-WebSoft-LLP/lmbrake) | A semantic cache that cuts LLM cost and latency |
| 🔒 [piiguard](https://github.com/DM-WebSoft-LLP/piiguard) | Detect and redact PII before it reaches an LLM |
| ❓ [abstain](https://github.com/DM-WebSoft-LLP/abstain) | Detect hallucinations by self-consistency and abstain when unsure |

## Using piiguard in your project? Add the badge

Paste this into your README so others can find it:

```markdown
[![PII-safe with piiguard](https://img.shields.io/badge/PII--safe%20with-piiguard-6c7bff)](https://github.com/DM-WebSoft-LLP/piiguard)
```

[![PII-safe with piiguard](https://img.shields.io/badge/PII--safe%20with-piiguard-6c7bff)](https://github.com/DM-WebSoft-LLP/piiguard)

## Built by DM WebSoft

**DM WebSoft** builds AI-native applications that are private and safe for production. 10+ years, 500+ projects.

📧 **bhargav@dmwebsoft.com** · 💬 **WhatsApp [+91 97128 00450](https://wa.me/919712800450)** · 🌐 [dmwebsoft.com](https://www.dmwebsoft.com)

## License

MIT © DM WebSoft LLP.
