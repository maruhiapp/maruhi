import { randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";

import type { WireWrappedDek } from "@maruhi/test-kit";
import type { ApiEndpointName, ApiParams, ApiPayload, ApiReply } from "@maruhi/test-kit/api";
import { apiRoute } from "@maruhi/test-kit/api";

interface ResponseWriter {
  writeHead(status: number, headers: Record<string, string>): unknown;
  end(payload: string): unknown;
}

export interface MockRequest {
  readonly method: string;
  readonly path: string;
  readonly query: Readonly<Record<string, string>>;
  readonly body: unknown;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
}

export interface MockResponse {
  readonly status: number;
  readonly json?: unknown;
  readonly bodyText?: string;
  readonly contentType?: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export type MockHandler = (
  request: MockRequest,
) => MockResponse | null | Promise<MockResponse | null>;

async function readBody(stream: AsyncIterable<Uint8Array>): Promise<string> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of stream) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parseBody(raw: string, contentType: string): unknown {
  if (raw.length === 0) {
    return raw;
  }
  if (contentType.includes("application/x-www-form-urlencoded")) {
    return Object.fromEntries(new URLSearchParams(raw));
  }
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function writeResponse(response: ResponseWriter, result: MockResponse): void {
  const payload = result.json !== undefined ? JSON.stringify(result.json) : (result.bodyText ?? "");
  response.writeHead(result.status, {
    ...result.headers,
    "content-type":
      result.contentType ?? (result.json !== undefined ? "application/json" : "text/plain"),
  });
  response.end(payload);
}

async function dispatch(
  chain: readonly MockHandler[],
  mockRequest: MockRequest,
  response: ResponseWriter,
): Promise<void> {
  try {
    for (const handler of chain) {
      const result = await handler(mockRequest);
      if (result !== null) {
        writeResponse(response, result);
        return;
      }
    }
    writeResponse(response, { status: 404, json: { error: "no handler" } });
  } catch (error) {
    writeResponse(response, {
      status: 500,
      bodyText: error instanceof Error ? error.message : "handler error",
    });
    throw error;
  }
}

export class MockServer {
  readonly origin: string;
  readonly requests: MockRequest[] = [];
  readonly #server: Server;

  private constructor(server: Server, origin: string) {
    this.#server = server;
    this.origin = origin;
  }

  static async start(handlers: readonly MockHandler[]): Promise<MockServer> {
    const chain = [...handlers, ...wrapUploadHandlers()];
    const server = createServer((request, response) => {
      void (async () => {
        const raw = await readBody(request);
        const url = new URL(request.url ?? "/", "http://localhost");
        const mockRequest: MockRequest = {
          method: request.method ?? "GET",
          path: url.pathname,
          query: Object.fromEntries(url.searchParams),
          body: parseBody(raw, String(request.headers["content-type"] ?? "")),
          headers: request.headers,
        };
        instance.requests.push(mockRequest);
        await dispatch(chain, mockRequest, response);
      })();
    });
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", resolve);
    });
    const address = server.address();
    if (address === null || typeof address === "string") {
      throw new Error("mock server address unavailable");
    }
    const instance = new MockServer(server, `http://127.0.0.1:${address.port}`);
    return instance;
  }

  async close(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      this.#server.close((error) => (error === undefined ? resolve() : reject(error)));
    });
  }
}

export function onRequest(
  method: string,
  path: string,
  respond: (request: MockRequest) => MockResponse | Promise<MockResponse>,
): MockHandler {
  return (request) =>
    request.method === method && request.path === path ? respond(request) : null;
}

export type EndpointRequest<Name extends ApiEndpointName> = Omit<MockRequest, "body"> & {
  readonly params: ApiParams<Name>;
  readonly body: [ApiPayload<Name>] extends [never] ? unknown : ApiPayload<Name>;
};

type EndpointReply<Name extends ApiEndpointName> = ApiReply<Name> & {
  readonly headers?: Readonly<Record<string, string>>;
};

export interface OffSpecReply {
  readonly offSpec: MockResponse;
}

export function offSpec(response: MockResponse): OffSpecReply {
  return { offSpec: response };
}

export type EndpointAnswer<Name extends ApiEndpointName> = EndpointReply<Name> | OffSpecReply;

export type EndpointResponder<Name extends ApiEndpointName> = (
  request: EndpointRequest<Name>,
) => EndpointAnswer<Name> | null | Promise<EndpointAnswer<Name> | null>;

export function onEndpoint<const Name extends ApiEndpointName>(
  name: Name,
  respond: EndpointResponder<Name>,
): MockHandler;
export function onEndpoint<const Name extends ApiEndpointName>(
  name: Name,
  where: Partial<ApiParams<Name>>,
  respond: EndpointResponder<Name>,
): MockHandler;
export function onEndpoint<const Name extends ApiEndpointName>(
  name: Name,
  whereOrRespond: Partial<ApiParams<Name>> | EndpointResponder<Name>,
  maybeRespond?: EndpointResponder<Name>,
): MockHandler {
  const route = apiRoute(name);
  const where: Readonly<Record<string, unknown>> =
    typeof whereOrRespond === "function" ? {} : whereOrRespond;
  const respond = typeof whereOrRespond === "function" ? whereOrRespond : maybeRespond;
  if (respond === undefined) {
    throw new Error(`onEndpoint(${name}): no responder`);
  }
  return async (request) => {
    const params = route.match(request.method, request.path);
    if (params === null) {
      return null;
    }
    const given: Readonly<Record<string, unknown>> = params;
    if (Object.entries(where).some(([key, value]) => given[key] !== value)) {
      return null;
    }
    const reply = await respond({ ...request, params, body: request.body as never });
    if (reply === null) {
      return null;
    }
    if ("offSpec" in reply) {
      return reply.offSpec;
    }
    const sent: MockResponse = reply;
    if (sent.bodyText !== undefined || sent.contentType !== undefined) {
      throw new Error(`${name}: a reply with its own body text or content type is offSpec`);
    }
    const verdict = route.verdictOf(reply.status, reply.json);
    if (!verdict.accepted) {
      throw new Error(verdict.refusal);
    }
    return verdict.contentType === undefined
      ? reply
      : { ...reply, contentType: verdict.contentType };
  };
}

const STAGED_EXPIRES_AT_MS = 4_102_444_800_000;

const stagedUploads = new Map<string, WireWrappedDek[]>();

function wrapUploadHandlers(): readonly MockHandler[] {
  return [
    onEndpoint("wrapUploads.open", () => {
      const uploadId = randomBytes(16).toString("hex");
      stagedUploads.set(uploadId, []);
      return { status: 200, json: { uploadId, expiresAtMs: STAGED_EXPIRES_AT_MS } };
    }),
    onEndpoint("wrapUploads.part", (request) => {
      const staged = stagedDeksOf(request.params.uploadId);
      staged.push(...request.body.deks);
      return {
        status: 200,
        json: { wrapCount: staged.length, expiresAtMs: STAGED_EXPIRES_AT_MS },
      };
    }),
  ];
}

function stagedDeksOf(uploadId: string): WireWrappedDek[] {
  const staged = stagedUploads.get(uploadId);
  if (staged === undefined) {
    throw new Error(`wrap upload ${uploadId} was never opened`);
  }
  return staged;
}

export function withStagedDeks<Body extends { readonly wrapUploadId: string }>(
  body: Body,
): Body & { readonly deks: readonly WireWrappedDek[] } {
  return { ...body, deks: [...stagedDeksOf(body.wrapUploadId)] };
}
