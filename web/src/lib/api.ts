export type APIErrorBody = {
  error: { code: string; field: string };
  request_id: string;
};
export class APIError extends Error {
  constructor(
    public readonly status: number,
    public readonly detail: APIErrorBody,
    // Shape and correlation checks, not a proof of transaction outcome.
    public readonly hasWireEnvelope = false,
  ) {
    super(detail.error.code);
    this.name = "APIError";
  }
}
type RequestOptions = {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
};
async function request(path: string, opts: RequestOptions, run: typeof fetch) {
  const headers: Record<string, string> = { "X-Servox-Request": "1" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  return run(path, {
    method: opts.method ?? "GET",
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    headers,
    signal: opts.signal,
    ...(opts.body === undefined ? {} : { body: JSON.stringify(opts.body) }),
  });
}
export async function health(
  signal?: AbortSignal,
  run: typeof fetch = fetch,
): Promise<boolean> {
  return (await request("/healthz", { signal }, run)).status === 200;
}
export async function api<T>(
  route: string,
  opts: RequestOptions = {},
  run: typeof fetch = fetch,
): Promise<T | undefined> {
  if (
    !route.startsWith("/") ||
    route.startsWith("//") ||
    /[\\\x00-\x1f#]/.test(route)
  )
    throw new TypeError("Expected an API-relative route");
  const u = new URL("/api/v1" + route, "https://servox.invalid");
  if (
    u.origin !== "https://servox.invalid" ||
    !u.pathname.startsWith("/api/v1/")
  )
    throw new TypeError("Route left API namespace");
  const response = await request(u.pathname + u.search, opts, run);
  if (!response.ok) {
    let detail: APIErrorBody = {
      error: { code: "invalid_json", field: "" },
      request_id: response.headers.get("X-Request-ID") ?? "",
    };
    let hasWireEnvelope = false;
    try {
      const data: unknown = await response.json();
      if (
        typeof data === "object" &&
        data !== null &&
        "error" in data &&
        "request_id" in data &&
        typeof data.request_id === "string" &&
        typeof data.error === "object" &&
        data.error !== null &&
        "code" in data.error &&
        "field" in data.error &&
        typeof data.error.code === "string" &&
        typeof data.error.field === "string"
      ) {
        detail = {
          error: { code: data.error.code, field: data.error.field },
          request_id: data.request_id,
        };
        // Preserve the legacy detail/status for presentation. Only an actual
        // closed, correlated JSON response may be used to distinguish a
        // documented transaction refusal from an ambiguous transport failure.
        hasWireEnvelope =
          Object.keys(data).length === 2 &&
          Object.keys(data.error).length === 2 &&
          !!data.request_id &&
          data.request_id === response.headers.get("X-Request-ID") &&
          response.headers
            .get("Content-Type")
            ?.split(";", 1)[0]
            .trim()
            .toLowerCase() === "application/json";
      }
    } catch {
      /* A proxy can return an empty error response. */
    }
    throw new APIError(response.status, detail, hasWireEnvelope);
  }
  if (response.status === 204 || response.status === 205) return undefined;
  return (await response.json()) as T;
}
