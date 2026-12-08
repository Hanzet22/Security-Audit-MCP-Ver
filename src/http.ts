#!/usr/bin/env node
import { createHash, timingSafeEqual } from "node:crypto";
import { createServer as createHttpServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { createServer as createMcpServer } from "./index.js";

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 8080;
const MCP_PATH = "/mcp";
const BODYLESS_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export interface HttpListenerOptions {
  host?: string;
  port?: number;
  allowedHosts?: string[];
  bearerToken?: string;
}

function requestToWebRequest(request: IncomingMessage, fallbackPort: number): Request {
  const host = request.headers.host ?? `127.0.0.1:${fallbackPort}`;
  const url = new URL(request.url ?? MCP_PATH, `http://${host}`);
  const headers = new Headers();
  for (const [name, value] of Object.entries(request.headers)) {
    if (Array.isArray(value)) {
      for (const item of value) headers.append(name, item);
    } else if (value !== undefined) {
      headers.set(name, value);
    }
  }
  const method = request.method ?? "GET";
  const init: RequestInit = { method, headers };
  if (!BODYLESS_METHODS.has(method)) {
    init.body = Readable.toWeb(request) as unknown as ReadableStream<Uint8Array>;
    (init as RequestInit & { duplex?: "half" }).duplex = "half";
  }
  return new Request(url, init);
}

async function respondWithWebResponse(webResponse: Response, response: ServerResponse): Promise<void> {
  const headers: Record<string, string> = {};
  webResponse.headers.forEach((value, name) => {
    headers[name] = value;
  });
  response.writeHead(webResponse.status, headers);
  if (!webResponse.body) {
    response.end();
    return;
  }
  const nodeStream = Readable.fromWeb(webResponse.body as unknown as Parameters<typeof Readable.fromWeb>[0]);
  nodeStream.on("error", () => response.destroy());
  nodeStream.pipe(response);
}

function writeJsonError(response: ServerResponse, status: number, payload: Record<string, unknown>, headers: Record<string, string> = {}): void {
  if (response.headersSent) {
    response.destroy();
    return;
  }
  response.writeHead(status, { "Content-Type": "application/json", ...headers });
  response.end(JSON.stringify(payload));
}

function isBearerAuthorized(request: IncomingMessage, bearerToken: string): boolean {
  const provided = request.headers.authorization ?? "";
  const expected = `Bearer ${bearerToken}`;
  const providedDigest = createHash("sha256").update(provided, "utf8").digest();
  const expectedDigest = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(providedDigest, expectedDigest);
}

export function createHttpListener(options: HttpListenerOptions = {}): Server {
  const host = options.host ?? DEFAULT_HOST;
  const port = options.port ?? DEFAULT_PORT;
  const bearerToken = options.bearerToken;
  const configuredAllowedHosts = options.allowedHosts;
  let resolvedPort = port;

  const allowedHosts = () => configuredAllowedHosts ?? [
    `${host}:${resolvedPort}`,
    `localhost:${resolvedPort}`,
    `127.0.0.1:${resolvedPort}`,
    `[::1]:${resolvedPort}`
  ];

  const listener = createHttpServer((request, response) => {
    void (async () => {
      let pathname: string;
      try {
        pathname = new URL(request.url ?? MCP_PATH, `http://${request.headers.host ?? "127.0.0.1"}`).pathname;
      } catch {
        writeJsonError(response, 400, { error: "Invalid request URL." });
        return;
      }

      if (pathname === "/") {
        writeJsonError(response, 200, {
          name: "security-audit-mcp-ver",
          transport: "streamable-http",
          endpoint: MCP_PATH
        });
        return;
      }

      if (pathname !== MCP_PATH) {
        writeJsonError(response, 404, { error: "Not found. MCP clients must connect to /mcp." });
        return;
      }

      if (bearerToken !== undefined && !isBearerAuthorized(request, bearerToken)) {
        writeJsonError(response, 401, { error: "Missing or invalid bearer token." }, { "WWW-Authenticate": "Bearer" });
        return;
      }

      const mcpServer = createMcpServer();
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableDnsRebindingProtection: true,
        allowedHosts: allowedHosts()
      });
      response.on("close", () => {
        void transport.close().catch(() => undefined);
        void mcpServer.close().catch(() => undefined);
      });

      try {
        await mcpServer.connect(transport);
        const webResponse = await transport.handleRequest(requestToWebRequest(request, port));
        await respondWithWebResponse(webResponse, response);
      } catch (error) {
        console.error("Security-Audit-MCP-Ver HTTP request error:", error);
        writeJsonError(response, 500, { error: "Internal server error." });
      }
    })();
  });

  listener.on("listening", () => {
    const address = listener.address();
    if (address && typeof address === "object") resolvedPort = address.port;
  });

  return listener;
}

function parsePort(value: string | undefined): number {
  if (value === undefined || value === "") return DEFAULT_PORT;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    console.error(`Invalid MCP_HTTP_PORT value: ${value}. Using default ${DEFAULT_PORT}.`);
    return DEFAULT_PORT;
  }
  return parsed;
}

const nodeMajor = Number(process.versions.node.split(".")[0]);

function main(): void {
  const host = process.env.MCP_HTTP_HOST ?? DEFAULT_HOST;
  const port = parsePort(process.env.MCP_HTTP_PORT);
  const listener = createHttpListener({
    host,
    port,
    ...(process.env.MCP_HTTP_BEARER_TOKEN ? { bearerToken: process.env.MCP_HTTP_BEARER_TOKEN } : {})
  });

  listener.listen(port, host, () => {
    console.error(`Security-Audit-MCP-Ver Streamable HTTP listening on http://${host}:${port}${MCP_PATH}`);
  });
}

const invokedDirectly = process.argv[1] !== undefined &&
  process.argv[1] === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  if (!Number.isInteger(nodeMajor) || nodeMajor < 22) {
    console.error(
      `Security-Audit-MCP-Ver requires Node.js 22 or newer. Detected Node.js ${process.versions.node}.`,
    );
    process.exit(1);
  }
  main();
}
