# piiscrub

**Zero-dependency local PII & secret scrubber for LLM prompts, datasets (CSV/JSONL/TXT/MD), and logs.**

Scan before you send prompts to external LLM APIs, commit fine-tuning datasets, or share support logs — 100% offline, instant, and zero external API calls.

## Why piiscrub?

- **Zero dependencies, 100% local**: Nothing leaves your machine.
- **High-signal detectors**: Private keys, AWS/OpenAI/Anthropic/GitHub/Stripe/Slack API keys, JWTs, Luhn-verified credit cards, US SSNs, emails, phone numbers, and public IPv4 addresses (automatically skips loopback/private IPs).
- **Safe in-place redaction**: `--scrub` replaces findings with deterministic tags (`[REDACTED_EMAIL]`, `[REDACTED_CARD]`, `[REDACTED_API_KEY]`, etc.) and saves a `*.piiscrub.bak` backup automatically.
- **Pipe-friendly**: Scrub prompts or logs on the fly with `cat prompts.jsonl | npx @farryq/piiscrub --stdin --scrub`.
- **CI/CD ready**: `--fail-on-pii`, `--fail-on-critical`, `--format markdown|json|html`, and a drop-in GitHub Action.

## Quick Start

```bash
# Instant zero-config demo
npx @farryq/piiscrub --demo

# Audit a directory or dataset
npx @farryq/piiscrub ./datasets

# Scrub in-place (creates *.piiscrub.bak backups)
npx @farryq/piiscrub ./datasets --scrub

# Pipe stdin through piiscrub
cat prompts.jsonl | npx @farryq/piiscrub --stdin --scrub > prompts.clean.jsonl

# Generate a standalone HTML audit report
npx @farryq/piiscrub ./datasets --format html --out pii-report.html
```

## GitHub Actions

```yaml
- uses: farryq/piiscrub@v0.1.0
  with:
    path: ./datasets
    fail-on-pii: "true"
    format: markdown
```

## License

MIT © [farryq](https://github.com/farryq)
