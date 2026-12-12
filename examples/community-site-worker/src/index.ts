import { createAuth, type Env } from "./auth.ts";
import { communityPage } from "./page.ts";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/auth/")) {
      return createAuth(env).handler(request);
    }
    if (url.pathname !== "/") return new Response("页面不存在", { status: 404 });
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
    }

    const auth = createAuth(env);
    const result = await auth.api.getSession({
      headers: request.headers,
      returnHeaders: true,
    }).catch(() => null);
    if (!result) {
      return new Response("暂时无法读取登录状态，请稍后刷新页面。", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    const { headers, response: session } = result;
    const page = communityPage(session?.user, env.AIRACCOUNT_ISSUER, url.searchParams.get("error"));
    // 会话续期或过期时，将 Better Auth 更新的 Cookie 一起发给浏览器。
    for (const cookie of headers.getSetCookie()) page.headers.append("Set-Cookie", cookie);
    return page;
  },
} satisfies ExportedHandler<Env>;
