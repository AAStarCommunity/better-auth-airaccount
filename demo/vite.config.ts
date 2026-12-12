// 不 import "vite"：vite 只是 vitest 的传递依赖，pnpm 不会把它提升到顶层 node_modules，
// 配置文件里无法解析。直接导出普通配置对象即可。
import { toNodeHandler } from "better-auth/node";
import { auth } from "./auth.js";

interface ConnectLike {
  use: (fn: (req: { url?: string }, res: unknown, next: () => void) => void) => void;
}

// 把 /api/auth/* 转发给 Better Auth。注意不能用 middlewares.use("/api/auth", ...) 挂载，
// connect 会裁掉前缀导致 Better Auth 拿不到完整 basePath；这里手动判断前缀、保持 req.url 不变。
const betterAuthApi = {
  name: "better-auth-api",
  configureServer(server: { middlewares: ConnectLike }) {
    const handler = toNodeHandler(auth.handler);
    server.middlewares.use((req, res, next) => {
      if (req.url?.startsWith("/api/auth")) {
        void handler(req as never, res as never);
      } else {
        next();
      }
    });
  },
};

export default {
  plugins: [betterAuthApi],
  server: {
    port: 5199,
    host: "localhost",
  },
};
