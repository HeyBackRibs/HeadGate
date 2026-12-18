# Multi-Provider Routing (Anthropic, xAI Grok & OpenAI)

Resolution precedence: CLI `--provider` > `HEADGATE_PROVIDER` > base `.headgate.yml` `provider` > first configured secret key (`anthropic`, `xai`, `openai-compatible`).
- **Anthropic Claude** (`ANTHROPIC_API_KEY`): `claude-sonnet-4-6` / `claude-opus-4-6` via `/v1/messages` (and `claude-code-action` for deep/security passes).
- **xAI Grok** (`XAI_API_KEY`): `grok-4.3` / `grok-4.7` via `/v1/responses` with `store: false` (zero data retention).
- **OpenAI-compatible** (`OPENAI_API_KEY`): `gpt-5.4` (override via `HEADGATE_MODEL`) at `HEADGATE_OPENAI_BASE_URL` / `OPENAI_BASE_URL` (`/v1/chat/completions`).
All three providers share one table-driven executor (`PROVS` in `.github/headgate/scripts/run-fast-review.js`) with retry/backoff, truncation rejection, strict markdown parsing, and fail-closed base64 ledger validation.
