# piiscrub

**Zero-dependency local PII & secret scrubber for LLM prompts, datasets (CSV/JSONL/TXT/MD), and logs.**

Scan, redact, or **reversibly tokenize** prompts before sending them to external LLM APIs — 100% offline, instant, and zero external API calls.

## What's New in v0.2.0

- **Reversible Token Mode (`--mode token` + `--map-out` + `--restore`)**: Replace `alice@acme.com` with `[EMAIL_1]` consistently across a prompt, send to an LLM, then restore the LLM's reply locally with zero data leakage.
- **SARIF 2.1.0 Output (`--format sarif`)**: Upload directly to GitHub Code Scanning / Security tab.
- **New Detectors**: Database connection URIs with passwords (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`), `Bearer` tokens, and mod-97 validated **IBAN** numbers.
- **Allowlisting**: Reads `.piiscrubignore` plus `--ignore <pattern>` and `--exclude-kind <kinds>`.

## Quick Start

```bash
# Instant zero-config demo (reversible token mode)
npx @farryq/piiscrub --demo

# Audit a directory or dataset
npx @farryq/piiscrub ./datasets

# Reversible LLM prompt round-trip
cat prompt.txt | npx @farryq/piiscrub --stdin --scrub --mode token --map-out map.json > safe_prompt.txt
cat llm_reply.txt | npx @farryq/piiscrub --stdin --restore map.json > final_reply.txt

# Scrub in-place (creates *.piiscrub.bak backups)
npx @farryq/piiscrub ./datasets --scrub

# Generate SARIF 2.1.0 for GitHub Code Scanning
npx @farryq/piiscrub ./datasets --format sarif --out piiscrub.sarif
```

## License

MIT © [farryq](https://github.com/farryq)


## Interactive Browser Companion (100% Offline)

Want to scrub sensitive prompts, logs, or documents visually in your browser with zero server uploads?
- Try **[SafeParse — Offline AI Privacy Redactor](https://safeparse.qufengyu.com)** or **[SafeAstra](https://astra.qufengyu.com)**
- Full-stack repo audit: `npx @farryq/repoguard .`
