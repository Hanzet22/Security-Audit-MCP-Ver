/**
 * Security-Audit-MCP-Ver
 * Copyright (C) 2026 Hanzet22
 * Licensed under GNU AGPL v3.0 or later. See LICENSE.
 *
 * Read-only source audit workflow. It never executes target code or probes
 * deployed services. Independent review is supplied as a separate input;
 * this MCP process does not claim to spawn independent agents.
 */
import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import {
  CoverageEntrySchema,
  FindingSchema,
  validateCoverage,
  validateFindings,
  verifyIndependentReview
} from "./audit/contracts.js";
import {
  validateCloudflareCoverageLedger,
  validateCloudflareFindings
} from "./audit/upstream.js";
import { prepareCloudflareReconnaissance } from "./audit/reconnaissance.js";
import { consolidateCloudflareHunterResults, prepareCloudflareHuntingWave } from "./audit/hunting.js";
import { orchestrateWorkerRun, validateCloudflareCoverageCritic, validateWorkerResult, validateWorkerTask } from "./audit/orchestration.js";

const API_ROOT = "https://api.github.com";
const MAX_FILE_BYTES = 300_000;
const MAX_API_RESPONSE_BYTES = 5_000_000;
const MAX_TREE_ITEMS = 500;
const MAX_SOURCE_CHARS = 100_000;
const token = process.env.GITHUB_TOKEN;

type RepoRef = { owner: string; repo: string; ref?: string };

function parseRepo(input: string, ref?: string): RepoRef {
  const raw = input.trim();
  let parts: string[];

  if (/^https?:\/\//i.test(raw)) {
    const url = new URL(raw);
    if (url.protocol !== "https:" ||
        !["github.com", "www.github.com"].includes(url.hostname.toLowerCase()) ||
        url.username || url.password || (url.port && url.port !== "443")) {
      throw new Error("Only standard HTTPS GitHub repository URLs without credentials or custom ports are accepted.");
    }
    if (url.search || url.hash) throw new Error("Repository URLs must not include query strings or fragments.");
    const pathname = url.pathname.replace(/\/$/, "");
    parts = pathname.slice(1).split("/");
    if (parts.at(-1)?.endsWith(".git")) parts[parts.length - 1] = parts.at(-1)!.slice(0, -4);
  } else {
    parts = raw.replace(/\.git$/, "").split("/");
  }

  if (parts.length !== 2 || parts.some(part => !part || part === "." || part === "..") ||
      !/^[A-Za-z0-9_.-]+$/.test(parts[0] ?? "") || !/^[A-Za-z0-9_.-]+$/.test(parts[1] ?? "")) {
    throw new Error("Repository must be owner/name or a GitHub repository URL.");
  }
  if (ref !== undefined && (!ref.trim() || ref.length > 200 || /[\u0000-\u001f\u007f]/.test(ref))) {
    throw new Error("Git reference must be non-empty, at most 200 characters, and contain no control characters.");
  }
  return { owner: parts[0]!, repo: parts[1]!, ...(ref ? { ref } : {}) };
}

async function github(path: string): Promise<any> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "Security-Audit-MCP-Ver"
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const response = await fetch(`${API_ROOT}${path}`, {
    headers,
    signal: AbortSignal.timeout(15_000)
  });
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`GitHub API returned HTTP ${response.status}.`);
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (!/application\/(?:json|vnd\.github\+json)/i.test(contentType)) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error("GitHub API returned an unexpected content type.");
  }

  const declaredLength = Number(response.headers.get("content-length") ?? 0);
  if (Number.isFinite(declaredLength) && declaredLength > MAX_API_RESPONSE_BYTES) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error("GitHub API response exceeds the configured size limit.");
  }

  if (!response.body) throw new Error("GitHub API returned an empty response body.");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_API_RESPONSE_BYTES) {
        await reader.cancel();
        throw new Error("GitHub API response exceeds the configured size limit.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("GitHub API returned invalid JSON.");
  }
}

function result(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

function failure(error: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify({
      error: error instanceof Error ? error.message : String(error)
    }) }],
    isError: true
  };
}

async function inspectRepo(repository: string, ref?: string) {
  const parsed = parseRepo(repository, ref);
  const base = `/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}`;
  const metadata = await github(base);
  const branch = parsed.ref ?? metadata.default_branch;
  const tree = await github(`${base}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
  if (!tree || !Array.isArray(tree.tree)) throw new Error("GitHub API returned an invalid repository tree.");
  const entries: Array<{ path: string; type: string; size: number | null }> = tree.tree.slice(0, MAX_TREE_ITEMS).map((item: { path: string; type: string; size?: number | null }) => ({
    path: item.path as string,
    type: item.type as string,
    size: item.size ?? null
  }));
  return {
    repository: metadata.full_name,
    default_branch: metadata.default_branch,
    ref: branch,
    visibility: metadata.visibility,
    license: metadata.license?.spdx_id ?? null,
    archived: Boolean(metadata.archived),
    truncated: Boolean(tree.truncated) || (tree.tree?.length ?? 0) > MAX_TREE_ITEMS,
    entries
  };
}

function categorize(path: string): "application" | "configuration" | "dependency" | "test" | "documentation" | "generated" | "unknown" {
  if (/(^|\/)(dist|build|coverage)(\/|$)/i.test(path)) return "generated";
  if (/(^|\/)vendor(\/|$)/i.test(path) ||
      /(^|\/)(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|Cargo\.lock|go\.sum)$/i.test(path) ||
      /(requirements.*\.txt)$/i.test(path)) return "dependency";
  if (/(^|\/)(test|tests|__tests__|spec)(\/|$)|\.(test|spec)\.[^.]+$/i.test(path)) return "test";
  if (/\.(md|mdx|rst|txt)$/i.test(path)) return "documentation";
  if (/\.(json|ya?ml|toml|ini|conf|config)$/i.test(path) || /(^|\/)(\.github|\.npmrc|\.nvmrc)(\/|$)/i.test(path)) return "configuration";
  if (/\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|php|rb|cs|swift|c|cc|cpp|h|hpp|sql)$/i.test(path)) return "application";
  return "unknown";
}

function redactEvidence(line: string): string {
  return line
    .replace(/((?:api[_-]?key|secret|password|token|authorization|access[_-]?key|client[_-]?secret)\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:(?:Bearer|Basic)\s+)?[^\s,;]+)/gi, "$1[REDACTED]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED]")
    .replace(/\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/gi, "[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g, "[REDACTED]")
    .replace(/\bhttps?:\/\/[^\s/@:]+:[^\s/@]+@/gi, "https://[REDACTED]@")
    .slice(0, 220);
}

function escapeMarkdown(value: string): string {
  return value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/([\x60*_{}\[\]()#+\-.!|>])/g, "\\$1")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function generateReport(
  repository: string,
  scope: string,
  findings: Array<z.infer<typeof FindingSchema>>,
  coverageComplete: boolean,
  verificationPassed: boolean,
  requestedStatus: "complete" | "incomplete"
) {
  const runComplete = requestedStatus === "complete" && coverageComplete && verificationPassed;
  const status = runComplete ? "complete" : "incomplete";
  const confirmed = findings.filter(item => item.verdict === "confirmed");
  const pending = findings.filter(item => item.verdict === "needs_validation");
  const rejected = findings.filter(item => item.verdict === "rejected");

  const report = [
    "# Security Audit Report",
    "",
    `- Repository: ${escapeMarkdown(repository)}`,
    `- Scope: ${escapeMarkdown(scope)}`,
    `- Run status: ${status}`,
    `- Confirmed: ${confirmed.length}`,
    `- Needs validation: ${pending.length}`,
    `- Rejected: ${rejected.length}`,
    "",
    status === "complete"
      ? "Coverage and independent-record verification gates were reported as passed by the caller."
      : "This run is incomplete. Do not interpret the current findings as a complete audit.",
    "",
    "## Confirmed findings",
    confirmed.length ? confirmed.map(item => `- **${escapeMarkdown(item.title)}** (${item.severity}, ${item.confidence}) — ${escapeMarkdown(item.description)}`).join("\n") : "No confirmed findings recorded.",
    "",
    "## Needs validation",
    pending.length ? pending.map(item => `- **${escapeMarkdown(item.title)}** — ${escapeMarkdown(item.description)} Blockers: ${item.blockers.map(escapeMarkdown).join("; ")}`).join("\n") : "No pending candidates.",
    "",
    "## Rejected candidates",
    rejected.length ? rejected.map(item => `- **${escapeMarkdown(item.title)}** — ${escapeMarkdown(item.rejection_reason)}`).join("\n") : "No rejected candidates.",
    "",
    "## Method and limitations",
    "- Source inspection only; target code was not executed.",
    "- No production or third-party endpoints were probed.",
    "- A pattern match is not proof of exploitability.",
    "- Independent verification is an explicit input gate, not an agent spawned by this server.",
    "- Any missing phase or unavailable validation environment must remain disclosed as incomplete."
  ].join("\n");

  const detail = [
    "# Findings Detail",
    "",
    ...findings.map(item => [
      `## ${escapeMarkdown(item.title)}`,
      `- Verdict: ${item.verdict}`,
      `- Fingerprint: ${escapeMarkdown(item.fingerprint)}`,
      `- Description: ${escapeMarkdown(item.description)}`,
      ...item.evidence.map(ev => `- Evidence: ${escapeMarkdown(ev.file)}:${ev.line} — ${escapeMarkdown(ev.description)}`),
      ...item.trace.map(step => `- Trace (${escapeMarkdown(step.kind)}): ${escapeMarkdown(step.file)}:${step.line} — ${escapeMarkdown(step.description)}`),
      item.verdict === "confirmed" ? `- Root cause: ${escapeMarkdown(item.root_cause)}` : `- Claimed root cause: ${escapeMarkdown(item.claimed_root_cause)}`,
      item.verdict === "confirmed" ? `- Affected boundary: ${escapeMarkdown(item.affected_boundary)}` : "",
      item.verdict === "confirmed" ? `- Impact: ${escapeMarkdown(item.impact)}` : "",
      item.verdict === "confirmed" ? `- Severity: ${item.severity}; confidence: ${item.confidence}` : "",
      item.verdict === "confirmed" ? `- Remediation: ${escapeMarkdown(item.remediation)}` : "",
      item.verdict === "rejected" ? `- Rejection reason: ${escapeMarkdown(item.rejection_reason)}` : "",
      item.verdict === "needs_validation" ? `- Blockers: ${item.blockers.map(escapeMarkdown).join("; ")}` : "",
      ""
    ].filter(Boolean).join("\n"))
  ].join("\n");

  const needsValidation = [
    "# Needs Validation",
    "",
    ...pending.map(item => `## ${escapeMarkdown(item.title)}\n\n${escapeMarkdown(item.description)}\n\nBlockers:\n${item.blockers.map(b => `- ${escapeMarkdown(b)}`).join("\n")}\n\nValidation plan: ${escapeMarkdown(item.validation_plan)}\n`)
  ].join("\n");

  return {
    run_status: status,
    "findings.json": JSON.stringify(findings, null, 2),
    "REPORT.md": report,
    "FINDINGS-DETAIL.md": detail,
    "NEEDS-VALIDATION.md": needsValidation
  };
}

const SAFE_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;

const WorkerTaskSchema = z.strictObject({
  contract_version: z.literal("1.0").describe("Contract schema version; must be exactly \"1.0\"."),
  task_id: z.string().regex(SAFE_ID_PATTERN).describe("Unique task identifier, 1-64 chars of lowercase letters, digits, underscores or hyphens, starting with a letter or digit."),
  worker_id: z.string().regex(SAFE_ID_PATTERN).describe("Identifier of the worker this task is assigned to, same character rules as task_id."),
  role: z.enum(["recon", "hunter", "critic", "verifier"]).describe("Workflow role the worker performs: recon (scout), hunter (find candidates), critic (review coverage), or verifier (independent validation)."),
  source_ref: z.string().min(1).max(200).refine(value => value.trim().length > 0).describe("Git commit SHA or reference the worker must review; all claims must cite this exact snapshot."),
  coverage_ids: z.array(z.string().min(1).max(65536)).min(1).max(10000)
    .refine(values => new Set(values).size === values.length)
    .describe("Non-empty list of unique coverage-unit IDs from the coverage ledger that this task covers."),
  allowed_paths: z.array(z.string().min(1).max(500)).min(1).max(5000)
    .refine(values => new Set(values).size === values.length)
    .describe("Unique repository-relative paths the worker is allowed to read or cite; anything outside is out of scope."),
  objective: z.string().min(1).max(3000).refine(value => value.trim().length > 0).describe("Concrete, self-contained instruction describing what the worker must examine or produce."),
  prohibited_actions: z.array(z.string().min(1).max(1000)).min(1).max(100)
    .refine(values => values.every(value => value.trim().length > 0))
    .describe("Explicit actions the worker must not take, e.g. executing target code or contacting deployed endpoints.")
});

const OrchestrationStateSchema = z.strictObject({
  version: z.literal("1.0").describe("State document schema version; must be exactly \"1.0\"."),
  run_id: z.string().regex(SAFE_ID_PATTERN).describe("Run identifier this state belongs to; lowercase letters, digits, underscores or hyphens."),
  phase: z.enum(["hunting", "critic_pending", "verification_pending", "ready_for_next_wave", "complete", "blocked"]).describe("Current orchestration phase: hunting, critic_pending, verification_pending, ready_for_next_wave, complete, or blocked."),
  assignments: z.array(z.strictObject({
    task_id: z.string().regex(SAFE_ID_PATTERN).describe("Worker task ID; must be unique across assignments."),
    worker_id: z.string().regex(SAFE_ID_PATTERN).describe("Worker ID; must be unique across assignments."),
    coverage_id: z.string().min(1).max(65536).describe("Coverage-unit ID being worked on; must be unique across assignments."),
    status: z.enum(["assigned", "completed", "blocked"]).describe("Assignment status: assigned, completed, or blocked.")
  })).min(1).max(100).refine(assignments =>
    new Set(assignments.map(item => item.task_id)).size === assignments.length &&
    new Set(assignments.map(item => item.worker_id)).size === assignments.length &&
    new Set(assignments.map(item => item.coverage_id)).size === assignments.length
  ).describe("All current assignments; task_id, worker_id and coverage_id must each be unique."),
  critic_gate_passed: z.boolean().describe("Whether the coverage-critic gate has passed for the current wave."),
  verification_passed: z.boolean().describe("Whether the independent-verification gate has passed for the current wave."),
  history: z.array(z.string().min(1).max(500)).max(1000).describe("Append-only log of orchestration steps already taken, one short line each.")
});

const HunterUncoveredSchema = z.strictObject({
    surface: z.string().min(1).max(2000).describe("Uncovered attack surface description."),
    boundary: z.string().min(1).max(2000).describe("Trust boundary the surface belongs to."),
    subsystem: z.string().min(1).max(2000).describe("Subsystem containing the surface."),
    attack_class: z.string().min(1).max(2000).describe("Attack class the surface is exposed to."),
    starting_paths: z.array(z.string().min(1).max(500)).min(1).max(100).describe("Repository-relative paths a future hunter should start from."),
    reason: z.string().min(1).max(3000).describe("Why this surface was not covered in this run.")
  });
const HunterResultSchema = z.strictObject({
  units: z.array(z.strictObject({
    coverage_id: z.string().min(1).max(65536).describe("Coverage-unit ID this result reports on."),
    disposition: z.enum(["covered", "candidate", "blocked"]).describe("Unit outcome: covered (reviewed, no candidates), candidate (reviewed, candidates found), or blocked (could not review; see unresolved)."),
    reviewed_paths: z.array(z.string().min(1).max(500)).min(1).max(5000)
      .refine(paths => new Set(paths).size === paths.length)
      .describe("Unique repository-relative paths actually reviewed for this unit."),
    checks: z.array(z.strictObject({
      agent_id: z.string().regex(SAFE_ID_PATTERN).describe("Identifier of the agent that performed this check."),
      reviewed_paths: z.array(z.string().min(1).max(500)).min(1).max(5000)
        .refine(paths => new Set(paths).size === paths.length)
        .describe("Unique paths this individual check reviewed."),
      invariant: z.string().min(1).max(5000).refine(value => value.trim().length > 0).describe("The security invariant or expectation the check verified."),
      method: z.enum(["source", "local"]).describe("How the check ran: source (source inspection only) or local (caller-promoted local artifact)."),
      result: z.string().min(1).max(5000).refine(value => value.trim().length > 0).describe("What the check observed, including exact evidence references."),
      artifact: z.string().max(1000).nullable().describe("Scratch-relative artifact path promoted by trusted parent-side code, or null for source-only checks.")
    })).min(1).max(1000).describe("At least one recorded check per unit."),
    candidate_fingerprints: z.array(z.string().min(1).max(500)).max(1000)
      .refine(values => new Set(values).size === values.length)
      .describe("Unique fingerprints of candidate findings produced for this unit."),
    unresolved: z.array(z.string().min(1).max(1000)).max(1000)
      .refine(values => values.every(value => value.trim().length > 0) && new Set(values).size === values.length)
      .describe("Unique descriptions of what could not be resolved; required when disposition is blocked.")
  })).min(1).max(10000).describe("Per-unit hunter results; at least one unit is required."),
  candidates: z.array(z.record(z.string(), z.unknown())).max(1000).describe("Structured candidate findings; each must carry a stable fingerprint and never a confirmed verdict."),
  hardening: z.array(z.string().min(1).max(2000)).max(1000)
    .refine(values => values.every(value => value.trim().length > 0))
    .describe("Non-finding hardening notes and positive source patterns observed during hunting."),
  uncovered: z.array(HunterUncoveredSchema).max(1000).describe("Surfaces that were not covered in this run, with the reason and suggested starting paths for a future run.")
});

export function createServer(): McpServer {
  const server = new McpServer({
    name: "security-audit-mcp-ver",
    version: "0.5.0"
  });

  server.registerTool("repository_inspect", {
    title: "Inspect repository metadata",
    description: "Fetch public metadata for one GitHub repository: description, visibility, default branch, archived flag, license SPDX id and HTML URL. Accepts either an \"owner/name\" identifier or a standard HTTPS GitHub URL. Use this first to confirm the target exists, is not archived, and to learn its default branch before calling repository_tree or repository_read_file. Read-only HTTP GET against api.github.com; no code is executed and no deployed service is contacted. Returns the metadata plus a security_note field; fails with a clear error for invalid identifiers, non-GitHub URLs, or unknown repositories.",
    annotations: { title: "Inspect repository metadata", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: z.object({
      repository: z.string().min(3).max(300).describe("GitHub repository as \"owner/name\" (for example \"octocat/Hello-World\") or a standard HTTPS GitHub URL without credentials, query strings or fragments.")
    })
  }, async ({ repository }) => {
    try {
      const parsed = parseRepo(repository);
      const data = await github(`/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}`);
      return result({
        repository: data.full_name,
        description: data.description,
        visibility: data.visibility,
        default_branch: data.default_branch,
        archived: data.archived,
        license: data.license?.spdx_id ?? null,
        html_url: data.html_url,
        security_note: "Metadata only; no code was executed or tested."
      });
    } catch (error) { return failure(error); }
  });

  server.registerTool("repository_tree", {
    title: "List repository tree paths",
    description: "List up to 500 file and directory paths from a GitHub repository's Git tree (recursive) via GitHub's API. Use it to map the repository structure, plan review scope, or locate files before reading them with repository_read_file. Paths are returned as { path, type, size } entries; the truncated flag is true when the tree was cut off at the 500-entry limit or GitHub truncated it, in which case narrow the scope with ref or inspect a subdirectory instead. Set ref to a branch, tag or commit SHA to list a specific snapshot; omit it to use the default branch. Read-only; no code is executed.",
    annotations: { title: "List repository tree", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: z.object({
      repository: z.string().min(3).max(300).describe("GitHub repository as \"owner/name\" or a standard HTTPS GitHub URL."),
      ref: z.string().max(200).optional().describe("Optional branch, tag or commit SHA to list; defaults to the repository's default branch.")
    })
  }, async ({ repository, ref }) => {
    try {
      const data = await inspectRepo(repository, ref);
      return result({
        repository: data.repository,
        ref: data.ref,
        truncated: data.truncated,
        returned_entries: data.entries.length,
        entries: data.entries
      });
    } catch (error) { return failure(error); }
  });

  server.registerTool("repository_read_file", {
    title: "Read one repository file",
    description: "Read exactly one text file (up to 300 KB UTF-8) from a GitHub repository via GitHub's contents API and return its decoded content. Use it to inspect source, configuration or documentation files cited by repository_tree or audit findings. Only single files are supported: directories, symlinks, binary content, absolute paths, backslashes, control characters, dot segments and empty path segments are rejected with an explicit error. Content is treated as untrusted data: it is never executed and never sent anywhere. Set ref to a branch, tag or commit SHA; omit it to read from the default branch.",
    annotations: { title: "Read repository file", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: z.object({
      repository: z.string().min(3).max(300).describe("GitHub repository as \"owner/name\" or a standard HTTPS GitHub URL."),
      path: z.string().min(1).max(500).describe("Repository-relative file path with forward slashes only, for example \"src/index.ts\"; must not be absolute or contain dot segments."),
      ref: z.string().max(200).optional().describe("Optional branch, tag or commit SHA to read from; defaults to the default branch.")
    })
  }, async ({ repository, path, ref }) => {
    try {
      if (path.startsWith("/") || path.includes("\\") ||
          /[\u0000-\u001f\u007f]/.test(path) ||
          path.split("/").some(part => part === "." || part === ".." || part === "")) {
        throw new Error("Absolute paths, backslashes, control characters, dot segments and empty path segments are not allowed.");
      }
      const parsed = parseRepo(repository, ref);
      const suffix = parsed.ref ? `?ref=${encodeURIComponent(parsed.ref)}` : "";
      const apiPath = path.split("/").map(encodeURIComponent).join("/");
      const data = await github(`/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/contents/${apiPath}${suffix}`);
      if (Array.isArray(data) || data.type !== "file") throw new Error("The requested path is not a single file.");
      if ((data.size ?? 0) > MAX_FILE_BYTES) throw new Error("File exceeds the 300 KB read limit.");
      if (data.encoding !== "base64" || typeof data.content !== "string") throw new Error("GitHub did not return a supported text file.");
      const base64 = data.content.replace(/\s/g, "");
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64)) {
        throw new Error("GitHub returned invalid base64 file content.");
      }
      const bytes = Buffer.from(base64, "base64");
      const content = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      if (content.includes("\u0000")) throw new Error("Binary-looking content is not supported.");
      return result({ repository: `${parsed.owner}/${parsed.repo}`, path, size_bytes: data.size, content });
    } catch (error) { return failure(error); }
  });

  server.registerTool("cloudflare_reconnaissance_prepare", {
    title: "Prepare Phase 1 reconnaissance artifacts",
    description: "Cloudflare Security Audit Skill Phase 1 adapter: synthesize four caller-supplied read-only scout reports (product stack, principals and controls, entry surfaces and sinks, local execution and deployment) into run-metadata.json, architecture.md and a canonical coverage-ledger.json validated by the upstream validator. Call this after scout reports for a pinned source_ref exist, then hand the returned ledger to cloudflare_hunting_wave_prepare. Pure computation on caller-supplied data: it spawns no agents, executes no target code and touches no external systems. Returns the artifact files plus validation status; invalid or inconsistent input is rejected with a structural error.",
    annotations: { title: "Prepare Phase 1 reconnaissance artifacts", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      run_id: z.string().min(1).max(100).describe("Stable run identifier used across all artifacts of this audit run."),
      repository: z.string().min(3).max(300).describe("GitHub repository under audit as \"owner/name\" or a standard HTTPS GitHub URL."),
      target: z.string().min(1).max(1000).describe("Human-readable description of the audit target, e.g. the product or component name."),
      source_ref: z.string().min(7).max(100).describe("Git commit SHA (7-100 chars) the run is pinned to; all artifacts cite this snapshot."),
      profile: z.enum(["quick", "standard", "deep"]).default("standard").describe("Run profile: quick (single merged validation pass), standard, or deep (full multi-pass). Defaults to standard."),
      scope_paths: z.array(z.string().min(1).max(500)).max(5000).default([]).describe("Repository-relative paths in scope; empty means the whole repository."),
      budget: z.number().int().nonnegative().nullable().default(null).describe("Optional total agent budget; null means no explicit budget."),
      prior_run_paths: z.array(z.string().min(1).max(1000)).max(100).optional().describe("Paths reviewed in a prior run of the same source, for same-source confirmation carry-over."),
      selected_companion_files: z.array(z.string().min(1).max(300)).max(100).optional().describe("Companion skill files selected for this run, by name."),
      scout_reports: z.strictObject({
        product_stack: z.array(z.strictObject({ statement: z.string().min(1).max(2000), refs: z.array(z.string().min(1).max(500)).min(1).max(30) })).max(100).describe("Scout statements about the product stack, each with 1-30 repository-relative or external references."),
        principals_controls: z.array(z.strictObject({ statement: z.string().min(1).max(2000), refs: z.array(z.string().min(1).max(500)).min(1).max(30) })).max(100).describe("Scout statements about security principals and controls, each with 1-30 references."),
        entry_surfaces_sinks: z.array(z.strictObject({ statement: z.string().min(1).max(2000), refs: z.array(z.string().min(1).max(500)).min(1).max(30) })).max(100).describe("Scout statements about entry surfaces and sinks, each with 1-30 references."),
        local_execution_deployment: z.array(z.strictObject({ statement: z.string().min(1).max(2000), refs: z.array(z.string().min(1).max(500)).min(1).max(30) })).max(100).describe("Scout statements about local execution and deployment facts, each with 1-30 references.")
      }).describe("The four scout reports; every statement must cite at least one reference."),
      coverage_units: z.array(z.strictObject({
        canonical_refs: z.strictObject({
          surface: z.string().min(1).max(4096),
          boundary: z.string().min(1).max(4096),
          subsystem: z.string().min(1).max(4096),
          attack_class: z.string().min(1).max(4096),
          lifecycle: z.string().min(1).max(4096).optional()
        }).describe("Canonical cross-run references; used for deterministic deduplication across runs."),
        surface: z.string().min(1).max(4096).describe("Attack surface description, e.g. an HTTP route or IPC entry point."),
        boundary: z.string().min(1).max(4096).describe("Trust boundary the surface crosses."),
        subsystem: z.string().min(1).max(4096).describe("Subsystem that owns the surface."),
        attack_class: z.string().min(1).max(4096).describe("Attack class the surface is exposed to, e.g. SSRF or path traversal."),
        lifecycle: z.string().min(1).max(4096).optional().describe("Optional lifecycle stage, e.g. build, deploy or runtime."),
        starting_paths: z.array(z.string().min(1).max(500)).min(1).max(100).describe("1-100 repository-relative paths a hunter should start from."),
        ordinary_attack_class_block: z.string().min(1).max(300).nullable().describe("Named ordinary attack-class skill block for this unit, or null when none applies."),
        selected_companion_blocks: z.array(z.string().min(1).max(300)).max(100).describe("Companion skill blocks selected for this unit."),
        excluded_blocks: z.array(z.strictObject({ block: z.string().min(1).max(300), reason: z.string().min(1).max(2000) })).max(100).describe("Skill blocks deliberately excluded from this unit, each with a reason.")
      })).max(5000).describe("Planned coverage units; at most 5000.")
    })
  }, async input => {
    try {
      return result({
        upstream: "cloudflare/security-audit-skill",
        upstream_commit: "c1c8a8c1471069fb0e188eeaff69b8e8db6564a8",
        phase: 1,
        ...prepareCloudflareReconnaissance(input)
      });
    } catch (error) { return failure(error); }
  });

  server.registerTool("cloudflare_hunting_wave_prepare", {
    title: "Plan the next hunting wave",
    description: "Cloudflare Security Audit Skill Phase 2 parent-side planner: validate a canonical coverage ledger, rank its planned units deterministically, assign at most max_hunters units to the next wave, and explicitly defer every untouched unit with a reason. Call it before each hunting wave, then give each assigned unit's task to a hunter and record outcomes with cloudflare_hunter_results_consolidate. Pure computation on caller-supplied data: it validates and ranks, but spawns no hunters and holds no state between calls. Returns the validated ledger, the assigned wave and the deferred units; an invalid ledger is rejected with structural errors.",
    annotations: { title: "Plan the next hunting wave", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      ledger: z.array(z.unknown()).max(10000).describe("Canonical coverage-ledger.json as a JSON array, as produced by cloudflare_reconnaissance_prepare."),
      max_hunters: z.number().int().min(0).max(100).describe("Maximum number of units to assign to this wave; 0 defers everything."),
      changed_paths: z.array(z.string().min(1).max(500)).max(5000).optional().describe("Repository-relative paths changed since a prior run, to prioritise revalidation."),
      prior_gap_ids: z.array(z.string().min(1).max(65536)).max(10000).optional().describe("Coverage-unit IDs left uncovered by prior runs, to prioritise this wave.")
    })
  }, async input => {
    try {
      return result(prepareCloudflareHuntingWave(input as Parameters<typeof prepareCloudflareHuntingWave>[0]));
    } catch (error) { return failure(error); }
  });

  server.registerTool("cloudflare_hunter_results_consolidate", {
    title: "Consolidate hunter results",
    description: "Cloudflare Security Audit Skill Phase 2 parent-side consolidator: validate structured hunter unit results against the ledger — unit ownership, reviewed paths, source/local check methods and parent-promoted artifact paths — then update only the assigned ledger units and return the merged ledger. Call it after hunters report back, before the coverage-critic gate. Pure computation: it never executes target code and never promotes artifacts itself; artifacts must already have been promoted by trusted parent-side code. Returns the updated ledger plus per-unit validation errors; results referencing unassigned coverage IDs are rejected.",
    annotations: { title: "Consolidate hunter results", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      ledger: z.array(z.unknown()).max(10000).describe("Current canonical coverage ledger as a JSON array."),
      assigned_coverage_ids: z.array(z.string().min(1).max(65536)).min(1).max(10000).describe("Coverage-unit IDs assigned in the wave being consolidated; only these units may change."),
      results: z.array(HunterResultSchema).max(100).describe("Structured hunter results, one per hunter; see the field descriptions for unit and check requirements."),
      promoted_artifacts: z.array(z.string().min(1).max(1000)).max(10000).optional().describe("Scratch-relative artifact paths already promoted by trusted parent-side code, if any.")
    })
  }, async input => {
    try {
      return result(consolidateCloudflareHunterResults(input as Parameters<typeof consolidateCloudflareHunterResults>[0]));
    } catch (error) { return failure(error); }
  });


  server.registerTool("cloudflare_coverage_critic", {
    title: "Review coverage with the critic gate",
    description: "Validate a caller-supplied full-ledger critic review: confirm that examined coverage IDs exist, register proposed missing units and reassignments, record accepted deferrals, and gate whether the next hunting wave may start. Call it after consolidating hunter results and before launching another wave. Pure computation on caller-supplied data: it does not spawn an independent critic, inspect source files, or modify the ledger beyond recording the review. Returns the validated review outcome and gate decision; an inconsistent review (e.g. examined IDs absent from the ledger) is rejected with structural errors.",
    annotations: { title: "Review coverage with the critic gate", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.strictObject({
      ledger: z.array(z.unknown()).max(10000).describe("Current canonical coverage ledger as a JSON array."),
      review: z.strictObject({
        reviewer_id: z.string().min(1).max(64).describe("Stable identifier of the critic that produced this review."),
        reviewed_at: z.string().min(1).max(100).describe("ISO-8601 timestamp or other unambiguous time marker of the review."),
        architecture_refs: z.array(z.string().min(1).max(1000)).min(1).max(500).describe("1-500 references into architecture.md or the architecture facts the review relied on."),
        examined_coverage_ids: z.array(z.string().min(1).max(65536)).max(10000).describe("Coverage-unit IDs the critic actually examined."),
        missing_units: z.array(z.strictObject({
          coverage_id: z.string().min(1).max(65536).describe("Proposed new coverage-unit ID."),
          reason: z.string().min(1).max(3000).describe("Why this gap must be covered."),
          starting_paths: z.array(z.string().min(1).max(500)).min(1).max(100).describe("1-100 repository-relative paths a hunter should start from.")
        })).max(1000).describe("Coverage gaps the critic proposes to add."),
        reassign_ids: z.array(z.strictObject({
          coverage_id: z.string().min(1).max(65536).describe("Coverage-unit ID to reassign."),
          reason: z.string().min(1).max(3000).describe("Why the current assignment is inadequate.")
        })).max(10000).describe("Units the critic wants reassigned, with reasons."),
        accepted_deferred_ids: z.array(z.strictObject({
          coverage_id: z.string().min(1).max(65536).describe("Coverage-unit ID accepted as deferred."),
          reason: z.string().min(1).max(3000).describe("Why deferral is acceptable.")
        })).max(10000).describe("Deferred units the critic accepts."),
        unresolved_questions: z.array(z.string().min(1).max(3000)).max(1000).describe("Open questions the critic could not resolve from source.")
      }).describe("The full critic review of the ledger.")
    })
  }, async input => {
    try { return result(validateCloudflareCoverageCritic(input as Parameters<typeof validateCloudflareCoverageCritic>[0])); }
    catch (error) { return failure(error); }
  });

  server.registerTool("worker_task_contract_validate", {
    title: "Validate a worker task contract",
    description: "Validate a versioned (contract_version 1.0) worker task contract before dispatching it to a worker: unique task and worker IDs, a known workflow role, a pinned source ref, unique coverage IDs and allowed paths, a concrete objective, and at least one explicit prohibited action. Call it whenever a task is created so malformed or unsafe assignments are rejected before any work starts. Pure validation: it checks structure and invariants only, does not start a worker, and does not verify that coverage IDs exist in any ledger. Returns { valid, task } on success or structured errors on failure.",
    annotations: { title: "Validate a worker task contract", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: WorkerTaskSchema.describe("The worker task contract; see field descriptions for ID, role, path and prohibited-action rules.")
  }, async task => {
    try { return result(validateWorkerTask(task)); }
    catch (error) { return failure(error); }
  });

  server.registerTool("worker_result_contract_validate", {
    title: "Validate a worker result",
    description: "Validate a worker result against its assigned task contract: matching task and worker IDs, a completed-or-blocked status, reviewed paths within the task's allowed_paths, and well-formed evidence references and summary. Call it on every result before recording it in the orchestration state. Pure validation on caller-supplied data: evidence references are checked for shape and ownership, not independently authenticated, so treat the result as an untrusted claim until separate verification. Returns { valid, result } on success or structured errors on failure.",
    annotations: { title: "Validate a worker result", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.strictObject({
      task: WorkerTaskSchema.describe("The task contract the worker was dispatched with."),
      worker_result: z.strictObject({
        contract_version: z.literal("1.0").describe("Result schema version; must be exactly \"1.0\"."),
        task_id: z.string().min(1).max(64).describe("ID of the task this result answers; must equal task.task_id."),
        worker_id: z.string().min(1).max(64).describe("ID of the worker reporting; must equal task.worker_id."),
        status: z.enum(["completed", "blocked"]).describe("Outcome: completed (objective attempted) or blocked (see blockers)."),
        reviewed_paths: z.array(z.string().min(1).max(500)).max(5000).describe("Repository-relative paths the worker reviewed; every path must be inside task.allowed_paths."),
        evidence_refs: z.array(z.string().min(1).max(2000)).max(10000).describe("References supporting the summary, e.g. file:line citations or artifact paths."),
        summary: z.string().min(1).max(10000).describe("What the worker did and found, in plain language."),
        blockers: z.array(z.string().min(1).max(3000)).max(1000).describe("For blocked results: what prevented progress and what would unblock it.")
      }).describe("The worker's claimed result; treated as an untrusted claim, not an attestation.")
    })
  }, async input => {
    try { return result(validateWorkerResult({ task: input.task as Parameters<typeof validateWorkerResult>[0]["task"], result: input.worker_result })); }
    catch (error) { return failure(error); }
  });

  server.registerTool("worker_orchestrator_step", {
    title: "Advance the orchestration state",
    description: "Advance a stateless, parent-held orchestration state machine one step through its gates: initialize (register assignments), record_result (record a validated worker outcome), record_critic (record the coverage-critic gate), record_verification (record the independent-verification gate) and next_wave (move surviving assignments to the next hunting wave). Validate every worker payload with worker_result_contract_validate before calling record_result. All state is caller-held unsigned JSON: passing it in and getting the next state back is the entire interaction — no agents, processes, queues or background jobs are spawned, and state is not an authorization or attestation boundary. Returns the updated state or a gate refusal with the exact reason.",
    annotations: { title: "Advance the orchestration state", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.discriminatedUnion("action", [
      z.strictObject({
        action: z.literal("initialize").describe("Start a new run and register its assignments."),
        run_id: z.string().min(1).max(64).describe("Unique run identifier; lowercase letters, digits, underscores or hyphens."),
        assignments: z.array(z.strictObject({
          task_id: z.string().min(1).max(64).describe("Worker task ID; must be unique across assignments."),
          worker_id: z.string().min(1).max(64).describe("Worker ID; must be unique across assignments."),
          coverage_id: z.string().min(1).max(65536).describe("Coverage-unit ID being worked on; must be unique across assignments.")
        })).min(1).max(100).describe("1-100 assignments to register for the first wave.")
      }),
      z.strictObject({ action: z.literal("record_result").describe("Record a validated worker outcome for one task."), state: OrchestrationStateSchema.describe("Current caller-held orchestration state."), task_id: z.string().min(1).max(64).describe("Task the result belongs to."), status: z.enum(["completed", "blocked"]).describe("Recorded outcome; must match the validated worker result.") }),
      z.strictObject({ action: z.literal("record_critic").describe("Record the coverage-critic gate outcome."), state: OrchestrationStateSchema.describe("Current caller-held orchestration state."), gate_passed: z.boolean().describe("Whether the critic gate passed.") }),
      z.strictObject({ action: z.literal("record_verification").describe("Record the independent-verification gate outcome."), state: OrchestrationStateSchema.describe("Current caller-held orchestration state."), passed: z.boolean().describe("Whether independent verification passed.") }),
      z.strictObject({ action: z.literal("next_wave").describe("Advance completed-and-gated state to the next hunting wave."), state: OrchestrationStateSchema.describe("Current caller-held orchestration state.") })
    ]).describe("The step to perform; exactly one action per call.")
  }, async input => {
    try { return result(orchestrateWorkerRun(input as Parameters<typeof orchestrateWorkerRun>[0])); }
    catch (error) { return failure(error); }
  });

  server.registerTool("audit_reconnaissance", {
    title: "Build Phase 1 inventory",
    description: "Phase 1 of the built-in audit workflow: fetch repository metadata and up to 500 paths from GitHub, classify each file (application, configuration, dependency, test, documentation, generated or unknown), and return an initial inventory in which every file is marked not_reviewed. Call it at the start of an audit to plan scope, then track progress yourself and drive coverage with audit_coverage_validate. Read-only; this is an inventory, not a security review — no verdicts are produced and no code is executed. The truncated flag warns when the tree was cut off; narrow the scope with ref in that case.",
    annotations: { title: "Build Phase 1 inventory", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: z.object({
      repository: z.string().min(3).max(300).describe("GitHub repository as \"owner/name\" or a standard HTTPS GitHub URL."),
      ref: z.string().max(200).optional().describe("Optional branch, tag or commit SHA to inventory; defaults to the default branch.")
    })
  }, async ({ repository, ref }) => {
    try {
      const data = await inspectRepo(repository, ref);
      const inventory = data.entries.filter(entry => entry.type === "blob").map(entry => ({
        path: entry.path,
        size: entry.size,
        category: categorize(entry.path),
        status: "not_reviewed",
        rationale: "Inventoried during reconnaissance; source review has not yet been completed."
      }));
      return result({
        phase: 1,
        repository: data.repository,
        ref: data.ref,
        visibility: data.visibility,
        truncated: data.truncated,
        scope_note: "This is an inventory, not a completed security review.",
        inventory
      });
    } catch (error) { return failure(error); }
  });

  server.registerTool("source_security_review", {
    title: "Generate heuristic source-review candidates",
    description: "Phase 2/3 of the built-in audit workflow: scan caller-supplied source text with six heuristic rules (dynamic evaluation, weak randomness, process execution, dynamic SQL, disabled TLS verification, unsafe HTML sinks) and return up to 100 line-level candidates with fingerprints, redacted evidence lines and rationales. Call it per source file during review to get leads worth tracing by hand. Candidates are leads only: verdict needs_validation is always set, no severity is assigned, no code is executed, and a match is never proof of a vulnerability — a human or separate reviewer must validate context and trust-boundary impact. Input is capped at 100 KB UTF-8; oversized input is rejected.",
    annotations: { title: "Generate heuristic source-review candidates", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      source: z.string().min(1).max(MAX_SOURCE_CHARS).describe("Raw source code to scan, up to 100 KB UTF-8. Treated as untrusted data: never executed."),
      filename: z.string().max(500).optional().describe("Optional repository-relative filename used in candidate fingerprints and file fields.")
    })
  }, async ({ source, filename }) => {
    if (Buffer.byteLength(source, "utf8") > 100_000) {
      return failure(new Error("Source input exceeds the 100 KB UTF-8 byte limit."));
    }
    const rules: Array<{ id: string; title: string; regex: RegExp; rationale: string }> = [
      { id: "JS_DYNAMIC_EVAL", title: "Dynamic code evaluation", regex: /\beval\s*\(|new\s+Function\s*\(/g, rationale: "Trace whether untrusted data can reach dynamic evaluation." },
      { id: "JS_WEAK_RANDOM", title: "Potentially non-cryptographic randomness", regex: /\bMath\.random\s*\(/g, rationale: "Check whether the value is used for a security-sensitive token or secret." },
      { id: "NODE_PROCESS_EXEC", title: "Process execution API", regex: /\b(exec|execSync|spawn|spawnSync)\s*\(/g, rationale: "Review trust boundaries, argument construction and shell options." },
      { id: "SQL_DYNAMIC", title: "Potential dynamic SQL construction", regex: /(?:query|execute)\s*\(\s*(?:`[^\n]*\$\{|['"][^'"]*\s\+)/gi, rationale: "Verify the database API and whether values are parameterized." },
      { id: "TLS_VERIFY_DISABLED", title: "TLS verification disabled", regex: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=['"]?0/g, rationale: "Check whether this setting is active outside isolated tests." },
      { id: "HTML_UNSAFE_SINK", title: "Potential unsafe HTML sink", regex: /\.innerHTML\s*=|dangerouslySetInnerHTML\s*=/g, rationale: "Trace whether untrusted content reaches the HTML sink and whether it is safely encoded." }
    ];
    const lines = source.split("\n");
    const candidates: Array<Record<string, unknown>> = [];
    for (const rule of rules) {
      rule.regex.lastIndex = 0;
      for (const match of source.matchAll(rule.regex)) {
        const line = source.slice(0, match.index ?? 0).split("\n").length;
        candidates.push({
          fingerprint: `${rule.id}:${filename ?? "unknown"}:${line}`,
          rule_id: rule.id,
          title: rule.title,
          file: filename ?? null,
          line,
          evidence: redactEvidence(lines[line - 1] ?? ""),
          rationale: rule.rationale,
          verdict: "needs_validation"
        });
        if (candidates.length >= 100) break;
      }
      if (candidates.length >= 100) break;
    }
    return result({
      phase: 3,
      review_type: "heuristic_candidate_generation",
      candidate_count: candidates.length,
      candidates,
      limitations: [
        "Pattern matches are leads, not proof of vulnerabilities.",
        "No severity is assigned.",
        "No code is executed and no deployed endpoint is contacted.",
        "A human or separate reviewer must validate source context and trust-boundary impact."
      ]
    });
  });

  server.registerTool("cloudflare_coverage_ledger_validate", {
    title: "Validate a coverage ledger",
    description: "Validate a canonical coverage-ledger.json document with the vendored upstream validator (validate-coverage-ledger.cjs) from Cloudflare Security Audit Skill at pinned commit c1c8a8c. Use it whenever a ledger is created or modified, before passing it to cloudflare_hunting_wave_prepare or cloudflare_coverage_critic. Pure validation of caller-supplied JSON: no files are read, no code is executed. Returns validity, upstream metadata and every structural or semantic error found.",
    annotations: { title: "Validate a coverage ledger", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      ledger: z.array(z.unknown()).max(10_000).describe("The coverage ledger as a JSON array; structure must follow the upstream canonical ledger schema.")
    })
  }, async ({ ledger }) => result({
    upstream: "cloudflare/security-audit-skill",
    upstream_validator: "validate-coverage-ledger.cjs",
    phase: 1,
    ...validateCloudflareCoverageLedger(ledger)
  }));

  server.registerTool("cloudflare_findings_validate", {
    title: "Validate upstream findings.json",
    description: "Validate a findings document against Cloudflare Security Audit Skill's upstream report-schema.json and semantic checks (verdict-specific required and forbidden fields, trace structure, fingerprint uniqueness). Use it in Phase 4 before writing final reports, on the records produced by candidate validation. Pure validation of caller-supplied JSON: no files are read, no code is executed. Returns validity, upstream metadata and every error; a valid result proves format and ledger consistency only, not correctness of the findings.",
    annotations: { title: "Validate upstream findings.json", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      findings: z.array(z.unknown()).max(1000).describe("Findings records as a JSON array; each record must match its verdict branch of the upstream report schema.")
    })
  }, async ({ findings }) => result({
    upstream: "cloudflare/security-audit-skill",
    upstream_validator: "validate-findings.cjs",
    phase: 4,
    ...validateCloudflareFindings(findings)
  }));

  server.registerTool("audit_coverage_validate", {
    title: "Validate Phase 2 coverage",
    description: "Phase 2 of the built-in audit workflow: check that every in-scope path is covered by exactly one coverage-ledger entry and that no ledger entry references a path outside scope. Call it before generating any report so coverage gaps are surfaced instead of silently accepted. Pure validation of caller-supplied data: nothing is fetched, no code is executed. Returns validity plus lists of uncovered scope paths and out-of-scope ledger entries.",
    annotations: { title: "Validate Phase 2 coverage", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      scope_paths: z.array(z.string().min(1)).max(5000).describe("Repository-relative paths declared in scope for the audit."),
      ledger: z.array(CoverageEntrySchema).max(5000).describe("Coverage-ledger entries; see CoverageEntrySchema field descriptions for the required shape.")
    })
  }, async ({ scope_paths, ledger }) => result({
    phase: 2,
    ...validateCoverage(scope_paths, ledger)
  }));

  server.registerTool("audit_findings_validate", {
    title: "Validate Phase 4 findings",
    description: "Phase 4 of the built-in audit workflow: validate finding records for structure, evidence fields (file plus line), trace consistency and unique fingerprints. Call it after candidates have been written up, before independent verification and reporting. Needs-validation records must not carry severity; confirmed records must carry root cause, impact, severity and confidence. Pure validation: no source is re-read and no code is executed. Returns validity, every structural error and the findings count.",
    annotations: { title: "Validate Phase 4 findings", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      findings: z.array(z.unknown()).max(1000).describe("Finding records to validate; each must match the FindingSchema verdict contracts.")
    })
  }, async ({ findings }) => {
    const checked = validateFindings(findings);
    return result({
      phase: 4,
      valid: checked.valid,
      errors: checked.errors,
      findings_count: checked.findings.length
    });
  });

  server.registerTool("audit_independent_verify", {
    title: "Check Phase 5 independent verification",
    description: "Phase 5 of the built-in audit workflow: cross-check findings against reviewer checks you obtained independently — one check per fingerprint recording agreement, whether the cited evidence actually matches, and a rationale. Call it before report generation; the report gate refuses to mark a run complete while checks are missing, disagreeing or duplicated. The tool compares records only: it does not spawn reviewers, contact anything, or create independence by itself — independence is your responsibility as the caller. Returns the gate outcome with missing_reviews, disagreements and duplicate-record lists.",
    annotations: { title: "Check Phase 5 independent verification", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      findings: z.array(FindingSchema).max(1000).describe("Findings to verify; must first pass audit_findings_validate."),
      checks: z.array(z.strictObject({
        fingerprint: z.string().min(1).describe("Fingerprint of the finding this check reviews; must match exactly one finding."),
        agrees: z.boolean().describe("Whether the reviewer agrees the finding is real as stated."),
        evidence_matches: z.boolean().describe("Whether the reviewer could reproduce every cited evidence location."),
        rationale: z.string().min(1).max(3000).describe("Why the reviewer agrees or disagrees, citing checked evidence.")
      })).max(1000).describe("Independent reviewer checks, one per finding fingerprint.")
    })
  }, async ({ findings, checks }) => {
    const findingsValidation = validateFindings(findings);
    const verification = findingsValidation.valid
      ? verifyIndependentReview(findings, checks)
      : { passed: false, missing_reviews: [], disagreements: [], duplicate_review_records: [], duplicate_finding_records: [], unknown_review_records: [] };
    return result({
      phase: 5,
      findings_validation: { valid: findingsValidation.valid, errors: findingsValidation.errors },
      ...verification
    });
  });

  server.registerTool("audit_report_generate", {
    title: "Generate Phase 6 audit reports",
    description: "Phase 6 of the built-in audit workflow: re-run the coverage and independent-verification gates, then generate target-neutral report artifacts — findings.json, REPORT.md, FINDINGS-DETAIL.md and NEEDS-VALIDATION.md. Call it last, after inventory, coverage, findings and independent checks all exist. The run is only marked complete when requested_status is complete, every scope path is covered, inventory_complete is true and every finding passed independent verification; otherwise the report says incomplete and must not be read as a full audit. Pure computation on caller-supplied data: nothing is fetched, no code is executed, reports are returned as strings for you to write where you want.",
    annotations: { title: "Generate Phase 6 audit reports", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: z.object({
      repository: z.string().min(1).max(300).describe("Repository label to print in the report, e.g. \"owner/name\"."),
      scope: z.string().min(1).max(2000).describe("Human-readable scope statement for the report header."),
      inventory_complete: z.boolean().describe("Whether Phase 1 inventoried the whole declared scope; false forces an incomplete run."),
      scope_paths: z.array(z.string().min(1)).min(1).max(5000).describe("Repository-relative paths declared in scope; must be non-empty."),
      coverage_ledger: z.array(CoverageEntrySchema).max(5000).describe("Coverage-ledger entries to gate against scope_paths."),
      findings: z.array(FindingSchema).max(1000).describe("Final finding records, already validated by audit_findings_validate."),
      independent_checks: z.array(z.strictObject({
        fingerprint: z.string().min(1).describe("Fingerprint of the finding this check reviews."),
        agrees: z.boolean().describe("Whether the reviewer agrees the finding is real as stated."),
        evidence_matches: z.boolean().describe("Whether the reviewer could reproduce every cited evidence location."),
        rationale: z.string().min(1).max(3000).describe("Why the reviewer agrees or disagrees.")
      })).max(1000).describe("Independent reviewer checks; every finding needs exactly one non-disagreeing match for a complete run."),
      requested_status: z.enum(["complete", "incomplete"]).describe("Status the caller requests; complete is downgraded automatically when any gate fails.")
    })
  }, async ({ repository, scope, inventory_complete, scope_paths, coverage_ledger, findings, independent_checks, requested_status }) => {
    const coverage = validateCoverage(scope_paths, coverage_ledger);
    const findingsValidation = validateFindings(findings);
    const verification = findingsValidation.valid
      ? verifyIndependentReview(findings, independent_checks)
      : { passed: false, missing_reviews: [], disagreements: [], duplicate_review_records: [], duplicate_finding_records: [], unknown_review_records: [] };
    const coverageGate = coverage.valid && inventory_complete;
    return result({
      ...generateReport(repository, scope, findings, coverageGate, findingsValidation.valid && verification.passed, requested_status),
      gates: {
        inventory_complete,
        coverage,
        findings: { valid: findingsValidation.valid, errors: findingsValidation.errors },
        independent_verification: verification
      }
    });
  });

  return server;
}

