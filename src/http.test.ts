import test from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createHttpListener } from "./http.js";

function listenOnEphemeralPort(listener: ReturnType<typeof createHttpListener>): Promise<number> {
  return new Promise((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", () => {
      const address = listener.address() as AddressInfo;
      resolve(address.port);
    });
  });
}

function closeListener(listener: ReturnType<typeof createHttpListener>): Promise<void> {
  listener.closeAllConnections();
  return new Promise((resolve, reject) => {
    listener.close(error => (error ? reject(error) : resolve()));
  });
}

const validWorkerTask = {
  contract_version: "1.0",
  task_id: "http-integration-task",
  worker_id: "http-integration-worker",
  role: "hunter",
  source_ref: "abcdef1234567",
  coverage_ids: ["coverage-http-1"],
  allowed_paths: ["src/index.ts"],
  objective: "Validate the Streamable HTTP request path.",
  prohibited_actions: ["Do not execute target code."]
};

test("Streamable HTTP transport initializes, discovers all tools, and validates a contract", async () => {
  const listener = createHttpListener({ host: "127.0.0.1", port: 0 });
  const port = await listenOnEphemeralPort(listener);
  const client = new Client({ name: "security-audit-mcp-ver-http-test", version: "1.0.0" });

  try {
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`)));

    const listed = await client.listTools();
    assert.equal(listed.tools.length, 18);

    const called = await client.callTool({
      name: "worker_task_contract_validate",
      arguments: validWorkerTask
    });
    assert.notEqual(called.isError, true);
    const textContent = called.content.find(item => item.type === "text");
    assert.ok(textContent && textContent.type === "text");
    const parsed = JSON.parse(textContent.text) as { valid?: boolean };
    assert.equal(parsed.valid, true);
  } finally {
    await client.close();
    await closeListener(listener);
  }
});

test("Streamable HTTP endpoint rejects requests without a bearer token when one is required", async () => {
  const listener = createHttpListener({ host: "127.0.0.1", port: 0, bearerToken: "integration-secret" });
  const port = await listenOnEphemeralPort(listener);

  try {
    const unauthorized = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })
    });
    assert.equal(unauthorized.status, 401);

    const authorized = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: "Bearer integration-secret"
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })
    });
    assert.equal(authorized.status, 200);
    await authorized.body?.cancel().catch(() => undefined);
  } finally {
    await closeListener(listener);
  }
});

test("Unknown paths return 404 and the root endpoint reports transport metadata", async () => {
  const listener = createHttpListener({ host: "127.0.0.1", port: 0 });
  const port = await listenOnEphemeralPort(listener);

  try {
    const notFound = await fetch(`http://127.0.0.1:${port}/other`);
    assert.equal(notFound.status, 404);
    await notFound.body?.cancel().catch(() => undefined);

    const root = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(root.status, 200);
    const rootPayload = (await root.json()) as { name?: string; transport?: string; endpoint?: string };
    assert.equal(rootPayload.name, "security-audit-mcp-ver");
    assert.equal(rootPayload.transport, "streamable-http");
    assert.equal(rootPayload.endpoint, "/mcp");
  } finally {
    await closeListener(listener);
  }
});
