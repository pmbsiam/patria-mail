interface Env {
  BACKEND_ORIGIN?: string;
  EDGE_SHARED_SECRET?: string;
  CORS_ORIGINS?: string;
}

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const HOP_BY_HOP = [
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
];

function json(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  const output = new Headers(JSON_HEADERS);
  new Headers(headers).forEach((value, key) => output.set(key, value));
  return new Response(JSON.stringify(body), { status, headers: output });
}

function configuredOrigins(env: Env): Set<string> {
  return new Set(
    (env.CORS_ORIGINS || "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean)
      .map((value) => {
        try {
          return new URL(value).origin;
        } catch {
          return "";
        }
      })
      .filter(Boolean),
  );
}

function corsHeaders(origin: string, allowed: Set<string>): Headers {
  const headers = new Headers({
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Requested-With, X-CSRF-Token",
    "Access-Control-Max-Age": "600",
    "Access-Control-Allow-Credentials": "true",
  });
  if (origin && allowed.has(origin)) headers.set("Access-Control-Allow-Origin", origin);
  return headers;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const requestUrl = new URL(request.url);
    const origin = request.headers.get("Origin") || "";
    const allowedOrigins = configuredOrigins(env);
    const cors = corsHeaders(origin, allowedOrigins);

    if (request.method === "OPTIONS") {
      if (origin && !allowedOrigins.has(origin)) {
        return json({ error: "Origin not allowed." }, 403, cors);
      }
      return new Response(null, { status: 204, headers: cors });
    }

    // Browsers must use one of the explicitly configured front-end origins.
    // Requests without an Origin header remain usable by server-side clients.
    if (origin && !allowedOrigins.has(origin)) {
      return json({ error: "Origin not allowed." }, 403, cors);
    }

    if (requestUrl.pathname === "/health" || requestUrl.pathname === "/health/") {
      return json({
        service: "patria-mail-api-gateway",
        status: "ok",
        backendConfigured: Boolean(env.BACKEND_ORIGIN),
        secretConfigured: Boolean(env.EDGE_SHARED_SECRET),
      }, 200, cors);
    }

    if (!env.BACKEND_ORIGIN || !env.EDGE_SHARED_SECRET) {
      return json({ error: "Patria API gateway is not configured." }, 503, cors);
    }

    let backend: URL;
    try {
      backend = new URL(env.BACKEND_ORIGIN);
      if (backend.protocol !== "https:" || backend.username || backend.password) {
        return json({ error: "BACKEND_ORIGIN must be a valid HTTPS origin." }, 500, cors);
      }
      if (backend.pathname !== "/" || backend.search || backend.hash) {
        return json({ error: "BACKEND_ORIGIN must contain only scheme and host." }, 500, cors);
      }
    } catch {
      return json({ error: "BACKEND_ORIGIN is invalid." }, 500, cors);
    }

    const target = new URL(requestUrl.pathname + requestUrl.search, backend);
    const headers = new Headers(request.headers);
    for (const name of HOP_BY_HOP) headers.delete(name);
    headers.delete("host");
    headers.delete("cf-connecting-ip");
    headers.set("X-Patria-Edge-Secret", env.EDGE_SHARED_SECRET);
    headers.set("X-Forwarded-Host", requestUrl.host);
    headers.set("X-Forwarded-Proto", requestUrl.protocol.replace(":", ""));

    try {
      const upstream = await fetch(target, {
        method: request.method,
        headers,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "manual",
        signal: AbortSignal.timeout(25_000),
      });

      const responseHeaders = new Headers(upstream.headers);
      for (const name of HOP_BY_HOP) responseHeaders.delete(name);
      cors.forEach((value, key) => responseHeaders.set(key, value));
      return new Response(upstream.body, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: responseHeaders,
      });
    } catch {
      return json({ error: "Patria backend is unavailable or timed out." }, 502, cors);
    }
  },
};
