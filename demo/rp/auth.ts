import type { GenericEndpointContext } from "@better-auth/core";
import { betterAuth, type Account } from "better-auth";
import { memoryAdapter, type MemoryDB } from "better-auth/adapters/memory";
import { genericOAuth } from "better-auth/plugins";
import { airAccountProvider, airAccountWalletFromAccount } from "../../src/provider.js";

// 社区站演示：内存数据库。登录跳到 AirAccount（默认本机 Passport http://localhost:8787）。
const db: MemoryDB = {
  user: [],
  session: [],
  account: [],
  verification: [],
};

function envOr(name: string, fallback: string): string {
  const value = process.env[name];
  return value && value.length > 0 ? value : fallback;
}

const clientSecret = process.env.AIRACCOUNT_CLIENT_SECRET;

// input: false also filters OAuth profiles. Only copy tokens accepted by
// genericOAuth during sign-in or linking, never arbitrary account updates.
// The latest verified ID token wins: when it carries no (or a malformed)
// wallet claim, walletAddress and chainId are cleared to null on purpose,
// e.g. after the user withdraws the wallet scope.
async function syncWallet(account: Account, ctx: GenericEndpointContext | null) {
  if (!ctx || !["/callback/:id", "/sign-in/social", "/link-social"].includes(ctx.path)) return;
  const wallet = airAccountWalletFromAccount(account);
  if (wallet) await ctx.context.internalAdapter.updateUser(account.userId, wallet);
}

export const auth = betterAuth({
  baseURL: "http://localhost:5299",
  // 仅用于本地演示的固定字符串，请勿用于任何真实环境
  secret: "demo-only-secret-not-for-production-32",
  database: memoryAdapter(db),
  emailAndPassword: { enabled: false },
  // Locally both sites live on "localhost" and browsers scope cookies by host,
  // not port: with Better Auth's default prefix this site's session cookie
  // would overwrite Passport's. Deployed sites have their own hostnames.
  advanced: { cookiePrefix: "community-site" },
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
  plugins: [
    genericOAuth({
      config: [
        airAccountProvider({
          clientId: envOr("AIRACCOUNT_CLIENT_ID", "airaccount-demo-web"),
          clientSecret: clientSecret && clientSecret.length > 0 ? clientSecret : undefined,
          issuer: envOr("AIRACCOUNT_ISSUER", "http://localhost:8787"),
        }),
      ],
    }),
  ],
});
