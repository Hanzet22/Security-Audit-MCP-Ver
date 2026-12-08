# Changelog

All notable project changes are documented here.

## [0.5.0] - 2026-12-09 — RELEASED

### Changed
- Raise Tool Definition Quality: every tool now ships an MCP `title` and full annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), expanded multi-sentence descriptions (purpose, when to use, limits, error behavior), and per-field `.describe()` documentation for all input schemas, including the shared worker-task, orchestration-state and hunter-result schemas.

### Added
- `glama.json` server metadata so the Glama MCP directory listing can be claimed by the maintainer.
- `Release` workflow that publishes a GitHub Release with generated notes whenever a `v*` tag is pushed.

## [0.4.0] - 2026-12-09 — RELEASED

### Added
- Streamable HTTP transport (`src/http.ts`, entry point `dist/http.js`) so any MCP-compatible AI agent can connect over HTTP: stateless endpoint at `/mcp`, root transport-metadata endpoint, DNS-rebinding protection, loopback binding by default, and optional bearer-token authentication via `MCP_HTTP_BEARER_TOKEN`.
- `npm run dev:http` and `npm run start:http` scripts for the HTTP transport.
- Integration tests covering HTTP tool discovery, tool calls, bearer-token enforcement, 404 routing, and root metadata.

### Changed
- Bump the package version to 0.4.0 and keep `package-lock.json` in sync.
- Bump the transitive dev dependency `cross-spawn` to 7.1.2, resolving the Critical advisory GHSA-ghv9-86vm-4v8m reported by OSV-Scanner.
- Update READMEs and `SETUP.md` to document both transports, HTTP client configuration, and HTTP security guidance.

### Security and integrity
- Restore the missing vendored upstream file `vendor/cloudflare-security-audit-skill/VALIDATION-AND-REPORTING.md` verbatim from upstream commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`; the full vendored skill now matches the pinned upstream commit byte-for-byte (verified against upstream blob hashes).

## [0.3.1] - 2026-11-04 — RELEASED

### Added
- Dedicated `SETUP.md` covering installation and configuration for Claude Code, OpenAI Codex CLI, Cursor and Visual Studio Code.
- Four-language README navigation and setup documentation links for English (EU), English (US), Bahasa Indonesia and Malay (Singapore).

### Changed
- Bump the package version to 0.3.1 and keep `package-lock.json` in sync.
- Clarify the local STDIO-only installation and client configuration guidance.

## [0.3.0] - 2026-11-04

### Security and correctness
- Reject malformed repository identifiers, dot-segment file paths, invalid base64 content, and invalid UTF-8 source files at the GitHub read boundary.
- Expand heuristic evidence redaction for common bearer/basic auth, GitHub, Slack, GitLab, Google, Stripe, AWS access-key, JWT, and URL-credential formats.
- Ensure report generation and independent verification reject duplicate finding fingerprints and unrelated reviewer records.
- Escape untrusted finding and scout-report text before emitting Markdown reports and architecture summaries.
- Require every deferred coverage unit to be explicitly accepted by the critic before the next-wave gate can pass.
- Classify vendored upstream material and package manifests as dependencies rather than generated output.
- Raise the minimum Node.js runtime to 22 because Node.js 20 reached end of life.
- Add fast-check property tests for duplicate fingerprints, one-to-one independent review, and unknown review references.
- Align MCP worker-task and hunter-result input schemas with their runtime contracts; reject empty task coverage/path scopes and hunter units without required checks at the protocol boundary.
- Upgrade OSV-Scanner to v2.7.0 and Anchore SBOM Action to v0.24.3, with action references pinned to immutable commits.

### Added
- MCP server factory and dedicated stdio entry point.
- In-process MCP client/server integration smoke test.
- Integration regression coverage for empty and duplicate worker-task scopes, unsafe worker identifiers, malformed nested task contracts, duplicate orchestration assignments, and hunter results missing required checks.
- Structured reconnaissance, hunting, coverage, findings, verification, and reporting workflow tools.
- Stateless caller-managed worker and critic orchestration contracts.
- GitHub API response boundary protections, including URL validation, bounded response reads, content-type checks, timeouts, and sanitized upstream errors.
- Integration checks for embedded URL credentials, non-standard ports, and repository path traversal.

### Changed
- README documentation now describes the 18 exposed MCP tools and the explicit, non-autonomous workflow model.
- Add contributor guidance and a release checklist covering CI, security review, SBOM handling, version consistency, and publication.
- Document the current stdio-only transport, GitHub token handling, fixed API/resource bounds, and caller-supplied evidence trust boundaries.
- CI now exercises supported Node.js LTS lines 22, 24, and 26 and uses `npm ci` with the committed npm-generated lockfile.

### Security
- Repository source inspection remains read-only; target source code is not executed and deployed endpoints are not probed.
- Upstream Cloudflare material remains attributed under its MIT license in the vendor directory.
