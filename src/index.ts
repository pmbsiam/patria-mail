interface Env {
  BACKEND_ORIGIN: string;
  EDGE_SHARED_SECRET: string;
  CORS_ORIGINS?: string;
}

const jsonHeaders = { "content-type": "application/json; charset=utf-8" };

function response(body: unknown, status = 200, headers: HeadersInit = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...jsonHeaders, ...headers },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const allowedOrigins = (env.CORS_ORIGINS || "")
      .split(",")
      .map((v) => v.trim())
      .filter(Boolean);
    const origin = request.headers.get("Origin") || "";
    const corsOrigin = allowedOrigins.includes(origin) ? origin : "";

    const cors: Record<string, string> = {
      "Vary": "Origin",
      "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type,Authorization",
      "Access-Control-Allow-Credentials": "true",
    };
    if (corsOrigin) cors["Access-Control-Allow-Origin"] = corsOrigin;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    if (!env.BACKEND_ORIGIN || !env.EDGE_SHARED_SECRET) {
      return response({ error: "Patria API is not configured yet." }, 503, cors);
    }

    let backend: URL;
    try {
      backend = new URL(env.BACKEND_ORIGIN);
      if (backend.protocol !== "https:") {
        return response({ error: "BACKEND_ORIGIN must use HTTPS." }, 500, cors);
      }
    } catch {
      return response({ error: "BACKEND_ORIGIN is invalid." }, 500, cors);
    }

    const target = new URL(url.pathname + url.search, backend);
    const headers = new Headers(request.headers);
    headers.delete("host");
    headers.set("X-Patria-Edge-Secret", env.EDGE_SHARED_SECRET);
    headers.set("X-Forwarded-Host", url.host);

    const upstream = await fetch(target, {
      method: request.method,
      headers,
      body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
      redirect: "manual",
    });

    const outHeaders = new Headers(upstream.headers);
    for (const [key, value] of Object.entries(cors)) outHeaders.set(key, value);
    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: outHeaders,
    });
  },
};
