import type { GenericEndpointContext } from "@better-auth/core";
import { betterAuth, type Account, type BetterAuthOptions } from "better-auth";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { genericOAuth } from "better-auth/plugins";
// Wrangler 的 esbuild 会打包仓库源码。发布到 npm 后改从 "@aastar/better-auth-airaccount/provider" 导入。
import { airAccountProvider, airAccountWalletFromAccount } from "../../../src/provider.ts";

export interface Env {
  DB: D1Database;
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL: string;
  AIRACCOUNT_ISSUER: string;
  AIRACCOUNT_CLIENT_ID: string;
}

// input: false 也会过滤 OAuth profile。只在认证流程中读取 Better Auth 已验证的 ID token。
async function syncWallet(account: Account, ctx: GenericEndpointContext | null) {
  if (!ctx || !["/callback/:id", "/sign-in/social", "/link-social"].includes(ctx.path)) return;
  const wallet = airAccountWalletFromAccount(account);
  if (wallet) await ctx.context.internalAdapter.updateUser(account.userId, wallet);
}

// 迁移生成器和 Worker 共用同一份表结构。
export function authOptions(env: Omit<Env, "DB" | "BETTER_AUTH_SECRET">) {
  return {
    baseURL: env.BETTER_AUTH_URL,
    onAPIError: { errorURL: env.BETTER_AUTH_URL },
    advanced: {
      cookiePrefix: "community-site", // 本地两个站同为 localhost，Cookie 不区分端口。
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] },
    },
    rateLimit: { enabled: true, storage: "database" },
    user: {
      additionalFields: {
        walletAddress: { type: "string", required: false, input: false },
        chainId: { type: "string", required: false, input: false },
      },
    },
    databaseHooks: {
      account: {
        create: { after: syncWallet },
        update: { after: syncWallet },
      },
    },
    hooks: {
      // 只走授权码 + PKCE，禁用 1.7.28 默认允许的客户端直接提交 ID token 的路径。
      before: createAuthMiddleware(async (ctx) => {
        if (["/sign-in/social", "/link-social"].includes(ctx.path) && ctx.body?.idToken) {
          throw new APIError("BAD_REQUEST", { message: "请通过 Passport 跳转登录" });
        }
      }),
    },
    plugins: [
      genericOAuth({
        config: [airAccountProvider({
          clientId: env.AIRACCOUNT_CLIENT_ID,
          issuer: env.AIRACCOUNT_ISSUER,
        })],
      }),
    ],
  } satisfies BetterAuthOptions;
}

export function createAuth(env: Env) {
  if (!env.BETTER_AUTH_SECRET || env.BETTER_AUTH_SECRET.trim().length < 32) {
    throw new Error("BETTER_AUTH_SECRET 必须至少包含 32 个字符");
  }
  return betterAuth({
    ...authOptions(env),
    secret: env.BETTER_AUTH_SECRET,
    database: env.DB,
  });
}
