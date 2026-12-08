/**
 * Tiny zero-dependency HTTP stub for tests. It lets the GitHub/AWS legs and the
 * canary test exercise the real request/response path without touching the
 * network or a real token.
 */

import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";

export interface StubResponse {
  status: number;
  headers?: Record<string, string>;
  body?: unknown;
  text?: string;
}

export interface StubRequest {
  method: string;
  path: string;
  authorization: string | undefined;
  body: string;
}

export interface StubHandlerInput {
  method: string;
  path: string;
  body: string;
  headers: IncomingMessage["headers"];
}

export type StubHandler = (input: StubHandlerInput) => StubResponse;

export interface StubServer {
  url: string;
  requests: StubRequest[];
  close: () => Promise<void>;
}

type RouteMap = Record<string, StubResponse | StubResponse[] | StubHandler>;

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function startStub(routes: RouteMap): Promise<StubServer> {
  const requests: StubRequest[] = [];
  const counts = new Map<string, number>();

  const server: Server = createServer(async (req, res) => {
    const body = await readBody(req);
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const path = url.pathname;
    const authorization =
      typeof req.headers.authorization === "string" ? req.headers.authorization : undefined;
    requests.push({ method: req.method ?? "GET", path, authorization, body });

    const route = routes[path];
    if (!route) {
      res.statusCode = 404;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ message: "not found in stub", path }));
      return;
    }

    let response: StubResponse;
    if (typeof route === "function") {
      response = route({
        method: req.method ?? "GET",
        path,
        body,
        headers: req.headers,
      });
    } else if (Array.isArray(route)) {
      const index = counts.get(path) ?? 0;
      counts.set(path, index + 1);
      response = route[Math.min(index, route.length - 1)] ?? { status: 500 };
    } else {
      response = route;
    }

    res.statusCode = response.status;
    for (const [name, value] of Object.entries(response.headers ?? {})) {
      res.setHeader(name, value);
    }

    if (response.text !== undefined) {
      res.setHeader("content-type", "text/plain");
      res.end(response.text);
      return;
    }

    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(response.body ?? {}));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${address.port}`;

  return {
    url,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}
