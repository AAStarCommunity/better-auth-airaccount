import { generateKeyPairSync } from "node:crypto";
import type { GenericEndpointContext } from "@better-auth/core";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { memoryAdapter, type MemoryDB } from "better-auth/adapters/memory";
import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { airAccountClient } from "../src/client.js";
import {
  airAccount,
  airAccountWalletClaims,
  WALLET_SCOPE,
  type AirAccountOptions,
  type AirAccountPasskeyAddedEvent,
  type AirAccountPasskeyRemovedEvent,
  type AirAccountPasskeyRow,
} from "../src/index.js";
import { createSoftAuthenticator, type CoseKey, type SoftAuthenticator } from "./authenticator.js";
import { createFakeKms } from "./fake-kms.js";

const ORIGIN = "https://passport.idoris.ai";
const RP_ORIGIN = "https://cos72.aastar.io";
const SECRET = "test-secret-test-secret-test-secret-32";
const LOGIN_ONLY: AirAccountOptions = { loginOnly: true, origins: [ORIGIN], relatedOrigins: [ORIGIN] };

function emptyDb(): MemoryDB {
  return { user: [], session: [], account: [], verification: [], airAccountPasskey: [] };
}

function createTestAuth(
  pluginOptions: Partial<AirAccountOptions> = {},
  extraOptions: Partial<BetterAuthOptions> = {},
  db: MemoryDB = emptyDb(),
) {
  const auth = betterAuth({
    database: memoryAdapter(db),
    baseURL: ORIGIN,
    secret: SECRET,
    emailAndPassword: { enabled: true },
    ...extraOptions,
    plugins: [airAccount({ ...LOGIN_ONLY, ...pluginOptions })],
  } satisfies BetterAuthOptions);
  return { auth, db };
}

/** 同一个库上的 KMS 模式实例。 */
function createKmsAuth(db: MemoryDB = emptyDb(), pluginOptions: Partial<AirAccountOptions> = {}) {
  const kms = createFakeKms();
  const ctx = createTestAuth(
    {
      loginOnly: false,
      origins: [RP_ORIGIN, ORIGIN],
      ...pluginOptions,
      kms: { fetch: kms.fetch },
    },
    {},
    db,
  );
  return { ...ctx, kms };
}

type TestContext = Pick<ReturnType<typeof createTestAuth>, "auth" | "db">;

interface CallResult {
  status: number;
  data: Record<string, unknown>;
  setCookie: string | null;
}

async function call(
  ctx: TestContext,
  path: string,
  options: { method?: "GET" | "POST"; body?: unknown; cookie?: string; headers?: Record<string, string> } = {},
): Promise<CallResult> {
  const headers = new Headers({ origin: ORIGIN, ...options.headers });
  if (options.body !== undefined) headers.set("content-type", "application/json");
  if (options.cookie) headers.set("cookie", options.cookie);
  const response = await ctx.auth.handler(
    new Request(`${ORIGIN}/api/auth${path}`, {
      method: options.method ?? "POST",
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    }),
  );
  const text = await response.text();
  return {
    status: response.status,
    data: (text.length > 0 ? JSON.parse(text) : null) as Record<string, unknown>,
    setCookie: response.headers.get("set-cookie"),
  };
}

function cookieOf(res: CallResult): string {
  expect(res.status).toBe(200);
  expect(res.setCookie).not.toBeNull();
  return res.setCookie!.split(";")[0]!;
}

async function signUp(ctx: TestContext, email = "ada@example.com", name = "Ada"): Promise<string> {
  return cookieOf(await call(ctx, "/sign-up/email", { body: { email, password: "password-123456", name } }));
}

async function emailSignIn(ctx: TestContext, email = "ada@example.com"): Promise<string> {
  return cookieOf(await call(ctx, "/sign-in/email", { body: { email, password: "password-123456" } }));
}

async function isSignedIn(ctx: TestContext, cookie: string): Promise<boolean> {
  return (await call(ctx, "/get-session", { method: "GET", cookie })).data !== null;
}

async function beginRegister(ctx: TestContext, cookie: string) {
  const res = await call(ctx, "/airaccount/register/options", { cookie });
  expect(res.status).toBe(200);
  return res.data as unknown as { challengeId: string; options: PublicKeyCredentialCreationOptionsJSON };
}

async function register(
  ctx: TestContext,
  cookie: string,
  authenticator: SoftAuthenticator,
  opts?: { origin?: string; coseKey?: CoseKey },
) {
  const { challengeId, options } = await beginRegister(ctx, cookie);
  const response = await authenticator.register(options, { origin: ORIGIN, ...opts });
  const res = await call(ctx, "/airaccount/register/verify", { cookie, body: { challengeId, response } });
  return { res, response, options, credentialId: response.id };
}

async function passkeySignIn(ctx: TestContext, authenticator: SoftAuthenticator, origin = ORIGIN) {
  const begin = await call(ctx, "/airaccount/sign-in/options");
  const { challengeId, options } = begin.data as unknown as {
    challengeId: string;
    options: PublicKeyCredentialRequestOptionsJSON;
  };
  const response = await authenticator.authenticate(options, { origin });
  return call(ctx, "/airaccount/sign-in/verify", { body: { challengeId, response } });
}

const removePasskey = (ctx: TestContext, cookie: string, credentialId: string) =>
  call(ctx, "/airaccount/passkeys/delete", { cookie, body: { credentialId } });

const passkeyRows = (ctx: TestContext) => ctx.db["airAccountPasskey"] as unknown as AirAccountPasskeyRow[];
const airAccountRows = (ctx: TestContext) =>
  (ctx.db["account"] as unknown as { providerId: string; userId: string }[]).filter(
    (row) => row.providerId === "airaccount",
  );

/** 把库里所有会话的创建时间改成若干秒之前。 */
function ageSessions(ctx: TestContext, seconds: number): void {
  for (const session of ctx.db["session"] as unknown as { createdAt: Date }[]) {
    session.createdAt = new Date(Date.now() - seconds * 1000);
  }
}

// 只登录模式不接受 kms 选项，所以在全局 fetch 上拦：任何外发请求都算失败。
const fetchSpy = vi.fn(async () => {
  throw new Error("login-only mode must not send any request");
});

beforeEach(() => {
  fetchSpy.mockClear();
  vi.stubGlobal("fetch", fetchSpy);
});

afterEach(() => {
  expect(fetchSpy).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

describe("只登录模式：登记与登录", () => {
  it("register/options 在本地生成：只有 ES256、无 attestation、可发现凭据、要求用户验证", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    const { options } = await beginRegister(ctx, cookie);
    expect(options.rp.id).toBe("aastar.io");
    expect(options.pubKeyCredParams).toEqual([{ alg: -7, type: "public-key" }]);
    expect(options.attestation).toBe("none");
    expect(options.authenticatorSelection).toEqual({
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "required",
    });
    expect(options.user.name).toBe("ada@example.com");
    expect(options.user.displayName).toBe("Ada");
    expect(options.excludeCredentials).toEqual([]);
    expect(Buffer.from(options.user.id, "base64url")).toHaveLength(32);

    const again = await beginRegister(ctx, cookie);
    expect(again.options.user.id).not.toBe(options.user.id);
    expect(again.options.challenge).not.toBe(options.challenge);
  });

  it("没有名字时 displayName 用邮箱", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx, "ada@example.com", "");
    const { options } = await beginRegister(ctx, cookie);
    expect(options.user.displayName).toBe("ada@example.com");
  });

  it("在 passport.idoris.ai 上用 rpId aastar.io 登记再登录，KMS 字段为 null，不调用 KMS", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    const authenticator = createSoftAuthenticator();
    const { res, options, credentialId } = await register(ctx, cookie, authenticator);
    expect(res.status).toBe(200);
    expect(res.data).toEqual({ credentialId, kmsKeyId: null });

    expect(passkeyRows(ctx)).toHaveLength(1);
    expect(passkeyRows(ctx)[0]).toMatchObject({
      credentialId,
      userHandle: options.user.id,
      kmsEndpoint: null,
      kmsKeyId: null,
      address: null,
    });
    expect(airAccountRows(ctx)).toHaveLength(1);

    const signedIn = await passkeySignIn(ctx, authenticator);
    const session = await call(ctx, "/get-session", { method: "GET", cookie: cookieOf(signedIn) });
    expect((session.data.user as { email: string }).email).toBe("ada@example.com");

    const status = await call(ctx, "/airaccount/status", { method: "GET", cookie });
    expect(status.data.passkeys).toMatchObject([{ credentialId, kmsEndpoint: null, kmsKeyId: null }]);
  });

  it("未列出的来源在登记和登录时都被拒绝", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    const authenticator = createSoftAuthenticator();
    for (const origin of ["https://evil.example", "https://idoris.ai", "https://x.passport.idoris.ai", RP_ORIGIN]) {
      const { res } = await register(ctx, cookie, authenticator, { origin });
      expect(res.status).toBe(400);
      expect(res.data.code).toBe("REGISTRATION_VERIFICATION_FAILED");
    }
    expect(passkeyRows(ctx)).toHaveLength(0);

    expect((await register(ctx, cookie, authenticator)).res.status).toBe(200);
    const signedIn = await passkeySignIn(ctx, authenticator, "https://evil.example");
    expect(signedIn.status).toBe(401);
    expect(signedIn.setCookie).toBeNull();
  });

  it("RS256、EdDSA 和不在 P-256 上的 ES256 公钥都被拒绝", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    const field = (value: string | undefined) => new Uint8Array(Buffer.from(value!, "base64url"));
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "jwk" });
    const ed = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
    const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey.export({ format: "jwk" });
    const keys: CoseKey[] = [
      [[1, 3], [3, -257], [-1, field(rsa.n)], [-2, field(rsa.e)]],
      [[1, 1], [3, -8], [-1, 6], [-2, field(ed.x)]],
      [[1, 2], [3, -7], [-1, 2], [-2, field(p384.x)], [-3, field(p384.y)]],
    ];
    for (const coseKey of keys) {
      const { res } = await register(ctx, cookie, createSoftAuthenticator(), { coseKey });
      expect(res.status).toBe(400);
      expect(res.data.code).toBe("REGISTRATION_VERIFICATION_FAILED");
    }
    expect(passkeyRows(ctx)).toHaveLength(0);
  });

  it("excludeCredentials 只列出本人仍绑定的凭据，并带 transports", async () => {
    const ctx = createTestAuth();
    const ada = await signUp(ctx);
    const bob = await signUp(ctx, "bob@example.com", "Bob");
    const first = await register(ctx, ada, createSoftAuthenticator());
    await register(ctx, bob, createSoftAuthenticator());
    // 没有 account 行的凭据不算已绑定
    passkeyRows(ctx).push({ ...passkeyRows(ctx)[0]!, id: "unbound", credentialId: "dW5ib3VuZA" });

    const { options } = await beginRegister(ctx, ada);
    expect(options.excludeCredentials).toEqual([
      { id: first.credentialId, type: "public-key", transports: ["internal"] },
    ]);
  });

  it("重复的凭据被拒绝，包括换一个用户来登记", async () => {
    const ctx = createTestAuth();
    const ada = await signUp(ctx);
    const bob = await signUp(ctx, "bob@example.com", "Bob");
    for (const cookie of [ada, bob]) {
      const { challengeId, options } = await beginRegister(ctx, cookie);
      const response = await createSoftAuthenticator().register(options, { origin: ORIGIN });
      passkeyRows(ctx).push({ id: `dup-${response.id}`, credentialId: response.id } as AirAccountPasskeyRow);
      const res = await call(ctx, "/airaccount/register/verify", { cookie, body: { challengeId, response } });
      expect(res.status).toBe(400);
      expect(res.data.code).toBe("REGISTRATION_VERIFICATION_FAILED");
    }
    expect(airAccountRows(ctx)).toHaveLength(0);
  });

  it("一种模式生成的 challenge 不能在另一种模式使用", async () => {
    const loginOnly = createTestAuth();
    const kmsMode = createKmsAuth(loginOnly.db);
    const cookie = await signUp(loginOnly);
    for (const [from, to] of [
      [loginOnly, kmsMode],
      [kmsMode, loginOnly],
    ] as const) {
      const { challengeId, options } = await beginRegister(from, cookie);
      const response = await createSoftAuthenticator().register(options, { origin: ORIGIN });
      const res = await call(to, "/airaccount/register/verify", { cookie, body: { challengeId, response } });
      expect(res.status).toBe(400);
      expect(res.data.code).toBe("CHALLENGE_NOT_FOUND");
    }
    expect(passkeyRows(loginOnly)).toHaveLength(0);
    expect(kmsMode.kms.calls.filter((c) => c.path.endsWith("/CompleteRegistration"))).toHaveLength(0);
  });

  it("KMS 模式仍写入 KMS 字段，options 不加 excludeCredentials", async () => {
    const ctx = createKmsAuth();
    const cookie = await signUp(ctx);
    const { res } = await register(ctx, cookie, createSoftAuthenticator());
    expect(res.status).toBe(200);
    expect(typeof res.data.kmsKeyId).toBe("string");
    expect(passkeyRows(ctx)[0]).toMatchObject({
      kmsEndpoint: "https://kms.aastar.io",
      kmsKeyId: res.data.kmsKeyId,
    });
    const { options } = await beginRegister(ctx, cookie);
    expect(options.excludeCredentials ?? []).toEqual([]);
  });

  it("只登录的 Passkey 不产生钱包 claims", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    expect((await register(ctx, cookie, createSoftAuthenticator())).res.status).toBe(200);
    const claims = airAccountWalletClaims(() => ctx.auth);
    const userId = passkeyRows(ctx)[0]!.userId;
    await expect(claims({ user: { id: userId }, scopes: [WALLET_SCOPE] })).resolves.toEqual({});
  });
});

describe("启动校验", () => {
  it("loginOnly 与 kms 同时给出时抛错", () => {
    expect(() => airAccount({ ...LOGIN_ONLY, kms: {} })).toThrow(/loginOnly/);
  });

  it("relatedOrigins 只放行逐条列出的裸 https 来源", () => {
    expect(() => airAccount(LOGIN_ONLY)).not.toThrow();
    expect(() => airAccount({ loginOnly: true, origins: [ORIGIN] })).toThrow(/rpId/);
    expect(() =>
      airAccount({ ...LOGIN_ONLY, origins: [ORIGIN, "https://other.idoris.ai"] }),
    ).toThrow(/other\.idoris\.ai is not on rpId/);
    for (const bad of [
      "https://*.idoris.ai",
      "http://passport.idoris.ai",
      "http://localhost:3000",
      `${ORIGIN}/`,
      `${ORIGIN}/login`,
      "passport.idoris.ai",
    ]) {
      expect(() => airAccount({ loginOnly: true, origins: [bad], relatedOrigins: [bad] })).toThrow(/bare https origin/);
    }
    expect(() => airAccount({ loginOnly: true, origins: [RP_ORIGIN], relatedOrigins: [ORIGIN] })).toThrow(
      /must also be in options\.origins/,
    );
  });

  it("KMS 模式下默认的 KMS 来源若是关联来源，必须显式给出 kms.origin", () => {
    const origins = [ORIGIN, RP_ORIGIN];
    expect(() => airAccount({ origins, relatedOrigins: [ORIGIN] })).toThrow(/kms\.origin must be set/);
    expect(() => airAccount({ origins, relatedOrigins: [ORIGIN], kms: { origin: RP_ORIGIN } })).not.toThrow();
  });

  it("registrationFreshAgeSeconds 必须是正整数", () => {
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "600" as unknown as number]) {
      expect(() => airAccount({ ...LOGIN_ONLY, registrationFreshAgeSeconds: bad })).toThrow(
        /registrationFreshAgeSeconds/,
      );
    }
  });
});

describe("registrationFreshAgeSeconds", () => {
  it("会话过旧时登记和删除返回 403 SESSION_NOT_FRESH，登录与 status 不受影响", async () => {
    const ctx = createTestAuth({ registrationFreshAgeSeconds: 600 });
    const cookie = await signUp(ctx);
    const authenticator = createSoftAuthenticator();
    const { credentialId } = await register(ctx, cookie, authenticator);
    ageSessions(ctx, 590);
    const { challengeId, options } = await beginRegister(ctx, cookie);
    const response = await createSoftAuthenticator().register(options, { origin: ORIGIN });

    ageSessions(ctx, 600);
    for (const res of [
      await call(ctx, "/airaccount/register/options", { cookie }),
      await call(ctx, "/airaccount/register/verify", { cookie, body: { challengeId, response } }),
      await removePasskey(ctx, cookie, credentialId),
    ]) {
      expect(res.status).toBe(403);
      expect(res.data.code).toBe("SESSION_NOT_FRESH");
    }
    expect(passkeyRows(ctx)).toHaveLength(1);
    expect((await call(ctx, "/airaccount/status", { method: "GET", cookie })).status).toBe(200);
    expect((await passkeySignIn(ctx, authenticator)).status).toBe(200);
  });

  it("KMS 模式同样生效；不设置时只按 Better Auth 的 freshAge", async () => {
    const limited = createKmsAuth(emptyDb(), { registrationFreshAgeSeconds: 600 });
    const limitedCookie = await signUp(limited);
    ageSessions(limited, 601);
    expect((await call(limited, "/airaccount/register/options", { cookie: limitedCookie })).status).toBe(403);
    expect(limited.kms.calls).toHaveLength(0);

    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    ageSessions(ctx, 23 * 3600);
    await beginRegister(ctx, cookie);
    ageSessions(ctx, 25 * 3600);
    const stale = await call(ctx, "/airaccount/register/options", { cookie });
    expect(stale.status).toBe(403);
    expect(stale.data.code).toBe("SESSION_NOT_FRESH");
  });
});

describe("删除 Passkey", () => {
  it("无会话返回 401，缺 credentialId 返回 400", async () => {
    const ctx = createTestAuth();
    expect((await call(ctx, "/airaccount/passkeys/delete", { body: { credentialId: "x" } })).status).toBe(401);
    const cookie = await signUp(ctx);
    expect((await call(ctx, "/airaccount/passkeys/delete", { cookie, body: {} })).status).toBe(400);
  });

  it("是唯一的 account 时也能删除；删除后不能再登录", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    const authenticator = createSoftAuthenticator();
    const { credentialId } = await register(ctx, cookie, authenticator);
    const accounts = ctx.db["account"] as unknown as { providerId: string }[];
    accounts.splice(accounts.findIndex((row) => row.providerId === "credential"), 1);
    expect(accounts).toHaveLength(1);

    const res = await removePasskey(ctx, cookie, credentialId);
    expect(res.status).toBe(200);
    expect(res.data).toEqual({ status: true });
    expect(passkeyRows(ctx)).toHaveLength(0);
    expect(ctx.db["account"]).toHaveLength(0);

    const signedIn = await passkeySignIn(ctx, authenticator);
    expect(signedIn.status).toBe(401);
    expect(signedIn.data.code).toBe("AUTHENTICATION_FAILED");
  });

  it("别人的 Passkey 与不存在的返回同样的错误，且什么都不改", async () => {
    const ctx = createTestAuth();
    const ada = await signUp(ctx);
    const adaOther = await emailSignIn(ctx);
    const bob = await signUp(ctx, "bob@example.com", "Bob");
    const bobOther = await emailSignIn(ctx, "bob@example.com");
    const authenticator = createSoftAuthenticator();
    const { credentialId } = await register(ctx, ada, authenticator);

    const foreign = await removePasskey(ctx, bob, credentialId);
    const unknown = await removePasskey(ctx, bob, "unknown");
    expect(foreign.status).toBe(404);
    expect(foreign.data.code).toBe("PASSKEY_NOT_FOUND");
    expect(unknown).toEqual(foreign);
    expect(await isSignedIn(ctx, adaOther)).toBe(true);
    expect(await isSignedIn(ctx, bobOther)).toBe(true);
    expect((await passkeySignIn(ctx, authenticator)).status).toBe(200);
  });

  it("只删指定的一个；其他会话失效（超过一页也是），当前会话和别人的会话保留", async () => {
    const ctx = createTestAuth({}, { advanced: { database: { defaultFindManyLimit: 2 } } });
    const cookie = await signUp(ctx);
    const bob = await signUp(ctx, "bob@example.com", "Bob");
    const authenticator = createSoftAuthenticator();
    const { credentialId } = await register(ctx, cookie, authenticator);
    const kept = await register(ctx, cookie, createSoftAuthenticator());
    const others = [cookieOf(await passkeySignIn(ctx, authenticator))];
    for (let i = 0; i < 4; i++) others.push(await emailSignIn(ctx));

    expect((await removePasskey(ctx, cookie, credentialId)).status).toBe(200);
    expect(passkeyRows(ctx).map((row) => row.credentialId)).toEqual([kept.credentialId]);
    expect(airAccountRows(ctx)).toHaveLength(1);
    for (const other of others) expect(await isSignedIn(ctx, other)).toBe(false);
    expect(await isSignedIn(ctx, cookie)).toBe(true);
    expect(await isSignedIn(ctx, bob)).toBe(true);
  });

  it("会话在 secondary storage 时同样失效，并触发 session.delete 钩子", async () => {
    for (const storeSessionInDatabase of [false, true]) {
      const store = new Map<string, string>();
      const deleted: string[] = [];
      const ctx = createTestAuth(
        {},
        {
          session: { storeSessionInDatabase },
          secondaryStorage: {
            get: async (key) => store.get(key) ?? null,
            set: async (key, value) => void store.set(key, value),
            delete: async (key) => void store.delete(key),
            getAndDelete: async (key) => {
              const value = store.get(key) ?? null;
              store.delete(key);
              return value;
            },
            increment: async () => 1,
          },
          databaseHooks: {
            session: { delete: { after: async (session) => void deleted.push(session.token) } },
          },
        },
      );
      const cookie = await signUp(ctx);
      const others = [await emailSignIn(ctx), await emailSignIn(ctx)];
      const { credentialId } = await register(ctx, cookie, createSoftAuthenticator());
      expect((await removePasskey(ctx, cookie, credentialId)).status).toBe(200);
      for (const other of others) expect(await isSignedIn(ctx, other)).toBe(false);
      expect(await isSignedIn(ctx, cookie)).toBe(true);
      // 会话不落库时 Better Auth 没有可触发钩子的行
      expect(deleted).toHaveLength(storeSessionInDatabase ? 2 : 0);
    }
  });

  it("宿主否决 account 删除时整体不变：500 PASSKEY_DELETE_FAILED，不撤会话，不回调", async () => {
    const onPasskeyRemoved = vi.fn(async () => {});
    const ctx = createTestAuth(
      { onPasskeyRemoved },
      {
        databaseHooks: {
          account: { delete: { before: async (account) => (account.providerId === "airaccount" ? false : undefined) } },
        },
      },
    );
    const cookie = await signUp(ctx);
    const other = await emailSignIn(ctx);
    const authenticator = createSoftAuthenticator();
    const { credentialId } = await register(ctx, cookie, authenticator);
    const res = await removePasskey(ctx, cookie, credentialId);
    expect(res.status).toBe(500);
    expect(res.data.code).toBe("PASSKEY_DELETE_FAILED");
    expect(onPasskeyRemoved).not.toHaveBeenCalled();
    expect(await isSignedIn(ctx, other)).toBe(true);
    expect((await passkeySignIn(ctx, authenticator)).status).toBe(200);
  });

  it("有会话撤不掉时继续撤其余的，照常回调，并返回 500 SESSION_REVOKE_FAILED", async () => {
    const onPasskeyRemoved = vi.fn(async () => {});
    let failures = 1;
    const ctx = createTestAuth(
      { onPasskeyRemoved },
      {
        logger: { log: () => {} },
        databaseHooks: {
          session: {
            delete: {
              before: async () => {
                if (failures-- > 0) throw new Error("hook failed");
              },
            },
          },
        },
      },
    );
    const cookie = await signUp(ctx);
    const others = [await emailSignIn(ctx), await emailSignIn(ctx)];
    const { credentialId } = await register(ctx, cookie, createSoftAuthenticator());
    const res = await removePasskey(ctx, cookie, credentialId);
    expect(res.status).toBe(500);
    expect(res.data.code).toBe("SESSION_REVOKE_FAILED");
    expect(passkeyRows(ctx)).toHaveLength(0);
    expect(onPasskeyRemoved).toHaveBeenCalledTimes(1);
    const alive = await Promise.all(others.map((other) => isSignedIn(ctx, other)));
    expect(alive.filter(Boolean)).toHaveLength(1);
  });

  it("只登录模式下不能用 /unlink-account 解绑，Passkey 和会话都不变", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx);
    const authenticator = createSoftAuthenticator();
    const { credentialId } = await register(ctx, cookie, authenticator);
    const account = ctx.db.account!.find((row) => row.accountId === credentialId)!;
    const res = await call(ctx, "/unlink-account", { cookie, body: { accountId: account.id } });
    expect(res.status).toBe(400);
    expect(res.data.code).toBe("PASSKEY_UNLINK_NOT_ALLOWED");
    expect((await passkeySignIn(ctx, authenticator)).status).toBe(200);
  });

  it("登录途中 Passkey 被删除时返回 401，不留下会话", async () => {
    const db = emptyDb();
    let deleteDuringSignIn = false;
    const ctx = createTestAuth(
      {},
      {
        databaseHooks: {
          session: {
            create: {
              before: async () => {
                if (!deleteDuringSignIn) return;
                db.account = db.account!.filter((row) => row.providerId !== "airaccount");
                db.airAccountPasskey = [];
              },
            },
          },
        },
      },
      db,
    );
    const cookie = await signUp(ctx);
    const authenticator = createSoftAuthenticator();
    await register(ctx, cookie, authenticator);
    const before = db.session!.length;
    deleteDuringSignIn = true;
    const res = await passkeySignIn(ctx, authenticator);
    expect(res.status).toBe(401);
    expect(res.setCookie).toBeNull();
    expect(db.session!.length).toBe(before);
    expect(await isSignedIn(ctx, cookie)).toBe(true);
  });

  it("与登记接口一样限流：60 秒内第 11 次返回 429", async () => {
    const ctx = createTestAuth({}, { rateLimit: { enabled: true } });
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) {
      statuses.push((await call(ctx, "/airaccount/passkeys/delete", { body: { credentialId: "x" } })).status);
    }
    expect(statuses).toEqual([...Array<number>(10).fill(401), 429]);
  });
});

describe("回调", () => {
  it("添加和删除在落库之后回调，并带上请求", async () => {
    const added: AirAccountPasskeyAddedEvent[] = [];
    const removed: AirAccountPasskeyRemovedEvent[] = [];
    const languages: (string | null | undefined)[] = [];
    const rowCounts: number[] = [];
    const seen = (c: GenericEndpointContext) => {
      languages.push(c.request?.headers.get("accept-language"));
      rowCounts.push(passkeyRows(ctx).length);
    };
    const ctx = createTestAuth({
      onPasskeyAdded: async (event, c) => {
        added.push(event);
        seen(c);
      },
      onPasskeyRemoved: async (event, c) => {
        removed.push(event);
        seen(c);
      },
    });
    const cookie = await signUp(ctx);
    const headers = { "accept-language": "zh-CN" };
    const { challengeId, options } = await beginRegister(ctx, cookie);
    const response = await createSoftAuthenticator().register(options, { origin: ORIGIN });
    await call(ctx, "/airaccount/register/verify", { cookie, headers, body: { challengeId, response } });
    const { userId, createdAt } = passkeyRows(ctx)[0]!;
    await call(ctx, "/airaccount/passkeys/delete", { cookie, headers, body: { credentialId: response.id } });

    const user = { id: userId, email: "ada@example.com", name: "Ada" };
    expect(added).toEqual([{ user, credentialId: response.id, createdAt }]);
    expect(removed).toEqual([{ user, credentialId: response.id, removedAt: expect.any(Date) }]);
    expect(languages).toEqual(["zh-CN", "zh-CN"]);
    expect(rowCounts).toEqual([1, 0]);
  });

  it("登记失败时不回调", async () => {
    const onPasskeyAdded = vi.fn(async () => {});
    const ctx = createTestAuth({ onPasskeyAdded });
    const cookie = await signUp(ctx);
    await register(ctx, cookie, createSoftAuthenticator(), { origin: "https://evil.example" });
    expect(onPasskeyAdded).not.toHaveBeenCalled();
  });

  it("回调抛错不影响结果，日志不含凭据标识", async () => {
    const logs: string[] = [];
    const fail = async (event: { credentialId: string }) => {
      throw new TypeError(`mail failed for ${event.credentialId}`);
    };
    const ctx = createTestAuth(
      { onPasskeyAdded: fail, onPasskeyRemoved: fail },
      {
        logger: {
          log: (level, message, ...args) => {
            if (level === "error") logs.push([message, ...args.map(String)].join(" "));
          },
        },
      },
    );
    const cookie = await signUp(ctx);
    const { res, credentialId } = await register(ctx, cookie, createSoftAuthenticator());
    expect(res.status).toBe(200);
    expect((await removePasskey(ctx, cookie, credentialId)).status).toBe(200);
    expect(passkeyRows(ctx)).toHaveLength(0);
    expect(logs).toHaveLength(2);
    expect(logs[0]).toContain("onPasskeyAdded callback failed (TypeError)");
    expect(logs[1]).toContain("onPasskeyRemoved callback failed (TypeError)");
    expect(logs.join("\n")).not.toContain(credentialId);
  });
});

describe("客户端", () => {
  it("deleteAirAccountPasskey 发 POST，且调用方不能覆盖 method / body", async () => {
    const $fetch = vi.fn(async () => ({ data: { status: true }, error: null }));
    const actions = airAccountClient().getActions($fetch as never, { notify: vi.fn() } as never);
    const headers = { "accept-language": "zh-CN" };
    await actions.deleteAirAccountPasskey({ credentialId: "cred-1" }, { headers, method: "GET", body: {} } as never);
    expect($fetch).toHaveBeenCalledWith("/airaccount/passkeys/delete", {
      method: "POST",
      body: { credentialId: "cred-1" },
      throw: false,
      headers,
    });
  });
});
