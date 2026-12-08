import { betterAuth, type BetterAuthOptions } from "better-auth";
import { memoryAdapter, type MemoryDB } from "better-auth/adapters/memory";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  airAccount,
  airAccountWalletClaims,
  WALLET_SCOPE,
  type AirAccountOptions,
  type AirAccountPasskeyRow,
} from "../src/index.js";
import { createSoftAuthenticator, type SoftAuthenticator } from "./authenticator.js";
import { createFakeKms, type FakeKms } from "./fake-kms.js";

const BASE_URL = "https://cos72.aastar.io";
const BASE_PATH = "/passport/api/auth";
const SECRET = "test-secret-test-secret-test-secret-32";

function createTestAuth(pluginOptions?: Partial<AirAccountOptions>, kms?: FakeKms) {
  const fakeKms = kms ?? createFakeKms();
  const db: MemoryDB = {
    user: [],
    session: [],
    account: [],
    verification: [],
    airAccountPasskey: [],
  };
  const auth = betterAuth({
    database: memoryAdapter(db),
    baseURL: BASE_URL,
    basePath: BASE_PATH,
    secret: SECRET,
    emailAndPassword: { enabled: true },
    plugins: [
      airAccount({
        origins: [BASE_URL],
        ...pluginOptions,
        kms: { fetch: fakeKms.fetch, ...pluginOptions?.kms },
      }),
    ],
  } satisfies BetterAuthOptions);
  return { auth, db, kms: fakeKms };
}

type TestContext = ReturnType<typeof createTestAuth>;

interface CallOptions {
  method?: "GET" | "POST";
  body?: unknown;
  cookie?: string;
  origin?: string | null;
}

interface CallResult {
  status: number;
  data: unknown;
  setCookie: string | null;
}

async function call(auth: TestContext["auth"], path: string, options: CallOptions = {}): Promise<CallResult> {
  const headers = new Headers();
  if (options.body !== undefined) headers.set("content-type", "application/json");
  if (options.origin !== null) headers.set("origin", options.origin ?? BASE_URL);
  if (options.cookie) headers.set("cookie", options.cookie);
  const response = await auth.handler(
    new Request(`${BASE_URL}${BASE_PATH}${path}`, {
      method: options.method ?? "GET",
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    }),
  );
  const text = await response.text();
  let data: unknown = null;
  try {
    data = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: response.status, data, setCookie: response.headers.get("set-cookie") };
}

function cookieOf(setCookie: string | null): string {
  expect(setCookie).not.toBeNull();
  const first = setCookie!.split(";")[0]!;
  return first;
}

async function signUp(auth: TestContext["auth"], email: string, name = "Ada"): Promise<string> {
  const res = await call(auth, "/sign-up/email", {
    method: "POST",
    body: { email, password: "password-123456", name },
  });
  expect(res.status).toBe(200);
  return cookieOf(res.setCookie);
}

function asRecord(value: unknown): Record<string, unknown> {
  expect(typeof value).toBe("object");
  expect(value).not.toBeNull();
  return value as Record<string, unknown>;
}

async function registerOptions(auth: TestContext["auth"], cookie: string) {
  const res = await call(auth, "/airaccount/register/options", { method: "POST", cookie });
  return res;
}

async function fullRegister(
  ctx: TestContext,
  cookie: string,
  authenticator: SoftAuthenticator,
  registerOpts?: { origin?: string; rpId?: string },
) {
  const optionsRes = await registerOptions(ctx.auth, cookie);
  expect(optionsRes.status).toBe(200);
  const { challengeId, options } = asRecord(optionsRes.data) as {
    challengeId: string;
    options: PublicKeyCredentialCreationOptionsJSON;
  };
  const response = await authenticator.register(options, registerOpts);
  const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
    method: "POST",
    cookie,
    body: { challengeId, response },
  });
  return { optionsRes, verifyRes, response, challengeId };
}

async function signInOptions(auth: TestContext["auth"]) {
  const res = await call(auth, "/airaccount/sign-in/options", { method: "POST" });
  expect(res.status).toBe(200);
  return asRecord(res.data) as { challengeId: string; options: PublicKeyCredentialRequestOptionsJSON };
}

async function fullSignIn(
  ctx: TestContext,
  authenticator: SoftAuthenticator,
  authOpts?: { origin?: string; rpId?: string; credentialId?: string; counter?: number },
) {
  const { challengeId, options } = await signInOptions(ctx.auth);
  const response = await authenticator.authenticate(options, authOpts);
  const verifyRes = await call(ctx.auth, "/airaccount/sign-in/verify", {
    method: "POST",
    body: { challengeId, response },
  });
  return { verifyRes, response, challengeId };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("airAccount plugin", () => {
  it("无会话调用 register/options 返回 401", async () => {
    const ctx = createTestAuth();
    const res = await call(ctx.auth, "/airaccount/register/options", { method: "POST" });
    expect(res.status).toBe(401);
  });

  it("完整登记：写入一行、响应不泄漏公钥、KMS CompleteRegistration 带 Origin 头、account 表有 airaccount 行", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const { verifyRes } = await fullRegister(ctx, cookie, authenticator);
    expect(verifyRes.status).toBe(200);

    const rows = ctx.db["airAccountPasskey"] as unknown as AirAccountPasskeyRow[];
    expect(rows).toHaveLength(1);
    expect(typeof rows[0]!.userId).toBe("string");
    expect(rows[0]!.userId.length).toBeGreaterThan(0);
    expect(typeof rows[0]!.publicKey).toBe("string");
    expect(rows[0]!.publicKey.length).toBeGreaterThan(0);

    // 响应里不能出现公钥
    const raw = JSON.stringify(verifyRes.data);
    expect(raw).not.toContain("publicKey");
    expect(raw).not.toContain(rows[0]!.publicKey);

    // KMS CompleteRegistration 被调用一次，且带 Origin 头
    const completeCalls = ctx.kms.calls.filter((c) => c.path.endsWith("/CompleteRegistration"));
    expect(completeCalls).toHaveLength(1);
    expect(completeCalls[0]!.headers["origin"]).toBe(BASE_URL);
    const beginCalls = ctx.kms.calls.filter((c) => c.path.endsWith("/BeginRegistration"));
    expect(beginCalls).toHaveLength(1);
    expect(beginCalls[0]!.headers["origin"]).toBe(BASE_URL);

    // account 表有一行 providerId = airaccount
    const accounts = ctx.db["account"] as unknown as { providerId: string; accountId: string }[];
    const airAccounts = accounts.filter((a) => a.providerId === "airaccount");
    expect(airAccounts).toHaveLength(1);
    expect(airAccounts[0]!.accountId).toBe(rows[0]!.credentialId);
  });

  it("用登记的 Passkey 登录：拿到 set-cookie，get-session 能得到同一用户", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const sessionUser = await call(ctx.auth, "/get-session", { cookie });
    const userId = (asRecord(asRecord(sessionUser.data).user) as { id: string }).id;

    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const { verifyRes } = await fullSignIn(ctx, authenticator);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.setCookie).toContain("better-auth.session_token");

    const sessionCookie = cookieOf(verifyRes.setCookie);
    const sessionRes = await call(ctx.auth, "/get-session", { cookie: sessionCookie });
    expect(sessionRes.status).toBe(200);
    const sessionData = asRecord(sessionRes.data);
    expect((asRecord(sessionData.user) as { id: string }).id).toBe(userId);
    expect((asRecord(verifyRes.data).user as { id: string }).id).toBe(userId);
  });

  it("同一个 challengeId + response 重放被拒绝", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const optionsRes = await registerOptions(ctx.auth, cookie);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const response = await authenticator.register(options);
    const body = { challengeId, response };
    const first = await call(ctx.auth, "/airaccount/register/verify", { method: "POST", cookie, body });
    expect(first.status).toBe(200);
    const replay = await call(ctx.auth, "/airaccount/register/verify", { method: "POST", cookie, body });
    expect(replay.status).toBeGreaterThanOrEqual(400);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(1);
  });

  it("origin 为 https://evil.example 的断言被拒绝，不建会话", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const { verifyRes } = await fullSignIn(ctx, authenticator, { origin: "https://evil.example" });
    expect(verifyRes.status).toBe(401);
    expect(verifyRes.setCookie).toBeNull();
  });

  it("rpId 为 evil.example 的断言被拒绝", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const { verifyRes } = await fullSignIn(ctx, authenticator, { rpId: "evil.example" });
    expect(verifyRes.status).toBe(401);
    expect(verifyRes.setCookie).toBeNull();
  });

  it("KMS 返回的 Options.rp.id 不是 aastar.io 时 register/options 拒绝", async () => {
    const ctx = createTestAuth();
    ctx.kms.setRpId("evil.example");
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const res = await registerOptions(ctx.auth, cookie);
    expect(res.status).toBe(502);
  });

  it("KMS BeginRegistration 出错或返回缺字段时回 502，不存 challenge", async () => {
    for (const reply of [
      () => new Response("boom", { status: 500 }),
      () => new Response("not json", { status: 200 }),
      () => Response.json({ ChallengeId: "c1", Options: { rp: { id: "aastar.io" } } }),
    ]) {
      const ctx = createTestAuth({ kms: { fetch: async () => reply() } });
      const cookie = await signUp(ctx.auth, "ada@example.com");
      const before = ctx.db.verification!.length;
      const res = await registerOptions(ctx.auth, cookie);
      expect(res.status).toBe(502);
      expect(asRecord(res.data).code).toBe("KMS_BEGIN_FAILED");
      expect(ctx.db.verification!.length).toBe(before);
    }
  });

  it("KMS CompleteRegistration 失败时不写任何东西", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    ctx.kms.failNextComplete();
    const authenticator = createSoftAuthenticator();
    const { verifyRes } = await fullRegister(ctx, cookie, authenticator);
    expect(verifyRes.status).toBe(502);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
    const accounts = ctx.db["account"] as unknown as { providerId: string }[];
    expect(accounts.filter((a) => a.providerId === "airaccount")).toHaveLength(0);
  });

  it("未知凭据登录返回 401", async () => {
    const ctx = createTestAuth();
    const { challengeId } = await signInOptions(ctx.auth);
    const res = await call(ctx.auth, "/airaccount/sign-in/verify", {
      method: "POST",
      body: {
        challengeId,
        response: { id: "unknown-credential-id", response: {} },
      },
    });
    expect(res.status).toBe(401);
    expect(res.setCookie).toBeNull();
  });

  it("counter 回退被拒绝", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    // 第一次登录成功，counter 变为 1
    const first = await fullSignIn(ctx, authenticator);
    expect(first.verifyRes.status).toBe(200);

    // 用更小的 counter 出断言 -> 回退，拒绝
    const rolled = await fullSignIn(ctx, authenticator, { counter: 0 });
    expect(rolled.verifyRes.status).toBe(401);
    expect(rolled.verifyRes.setCookie).toBeNull();
  });

  it("status 不含 publicKey / counter", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const res = await call(ctx.auth, "/airaccount/status", { cookie });
    expect(res.status).toBe(200);
    const raw = JSON.stringify(res.data);
    expect(raw).not.toContain("publicKey");
    expect(raw).not.toContain("counter");
    const passkeys = (asRecord(res.data).passkeys) as Record<string, unknown>[];
    expect(passkeys).toHaveLength(1);
    expect(typeof passkeys[0]!.credentialId).toBe("string");
    expect(typeof passkeys[0]!.kmsKeyId).toBe("string");
  });

  it("用户 B 拿用户 A 的 register challengeId 去 verify 被拒绝", async () => {
    const ctx = createTestAuth();
    const cookieA = await signUp(ctx.auth, "ada@example.com", "Ada");
    const cookieB = await signUp(ctx.auth, "bob@example.com", "Bob");

    const optionsRes = await registerOptions(ctx.auth, cookieA);
    expect(optionsRes.status).toBe(200);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };

    const authenticatorB = createSoftAuthenticator();
    const response = await authenticatorB.register(options);
    const res = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie: cookieB,
      body: { challengeId, response },
    });
    expect(res.status).toBe(401);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
  });

  it("过期的 challenge 被拒绝", async () => {
    const ctx = createTestAuth({ challengeTtlSeconds: 60 });
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();

    vi.useFakeTimers();
    const optionsRes = await registerOptions(ctx.auth, cookie);
    expect(optionsRes.status).toBe(200);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const response = await authenticator.register(options);
    vi.advanceTimersByTime(61_000);
    const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie,
      body: { challengeId, response },
    });
    vi.useRealTimers();

    expect(verifyRes.status).toBeGreaterThanOrEqual(400);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
  });

  it("airAccountWalletClaims：无 wallet scope 返回 {}，有则返回地址", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const sessionUser = await call(ctx.auth, "/get-session", { cookie });
    const userId = (asRecord(asRecord(sessionUser.data).user) as { id: string }).id;

    // 第一阶段 address 总是空，测试直接写一条带 address 的记录
    (ctx.db["airAccountPasskey"] as unknown as AirAccountPasskeyRow[]).push({
      id: "row-1",
      userId,
      credentialId: "cred-1",
      publicKey: "cHVia2V5",
      counter: 0,
      transports: "internal",
      kmsEndpoint: "https://kms.aastar.io",
      kmsKeyId: "key-1",
      address: "0x1234567890abcdef",
      chainId: 1,
      createdAt: new Date(),
    });

    const claims = airAccountWalletClaims(() => ctx.auth);
    await expect(claims({ user: { id: userId }, scopes: ["openid", "profile"] })).resolves.toEqual({});
    await expect(claims({ user: { id: userId }, scopes: [WALLET_SCOPE] })).resolves.toEqual({
      wallet_address: "0x1234567890abcdef",
      chain_id: 1,
    });
    await expect(claims({ user: { id: "no-such-user" }, scopes: [WALLET_SCOPE] })).resolves.toEqual({});
  });

  it("启动校验：origins 为空 / http 非 localhost / kms.endpoint 非 https 抛错", () => {
    expect(() => airAccount({ origins: [] })).toThrow();
    expect(() => airAccount({ origins: ["http://example.com"] })).toThrow();
    expect(() => airAccount({ origins: ["https://cos72.aastar.io"], kms: { endpoint: "http://kms.example.com" } })).toThrow();
    expect(() => airAccount({ rpId: "localhost", origins: ["https://localhost:8443"] })).not.toThrow();
    expect(() => airAccount({ origins: ["https://cos72.aastar.io/passport"] })).toThrow(/bare origin/);
    expect(() => airAccount({ origins: ["https://4seas.xyz"] })).toThrow(/rpId/);
    expect(() => airAccount({ origins: ["https://evil-aastar.io"] })).toThrow(/rpId/);
  });
});
