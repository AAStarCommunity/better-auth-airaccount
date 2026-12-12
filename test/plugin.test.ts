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
import { createSoftAuthenticator, withMismatchedId, type SoftAuthenticator } from "./authenticator.js";
import { createFakeKms, type FakeKms } from "./fake-kms.js";

const BASE_URL = "https://cos72.aastar.io";
const BASE_PATH = "/passport/api/auth";
const SECRET = "test-secret-test-secret-test-secret-32";

function createTestAuth(
  pluginOptions?: Partial<AirAccountOptions>,
  kms?: FakeKms,
  extraOptions?: Partial<BetterAuthOptions>,
) {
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
    ...extraOptions,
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

function errorCode(res: CallResult): unknown {
  return asRecord(res.data).code;
}

async function registerOptions(auth: TestContext["auth"], cookie: string) {
  const res = await call(auth, "/airaccount/register/options", { method: "POST", cookie });
  return res;
}

async function fullRegister(
  ctx: TestContext,
  cookie: string,
  authenticator: SoftAuthenticator,
  registerOpts?: { origin?: string; rpId?: string; fmt?: string; crossOrigin?: boolean },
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
  authOpts?: {
    origin?: string;
    rpId?: string;
    credentialId?: string;
    counter?: number;
    crossOrigin?: boolean;
    userHandle?: string | null;
  },
) {
  const { challengeId, options } = await signInOptions(ctx.auth);
  const response = await authenticator.authenticate(options, authOpts);
  const verifyRes = await call(ctx.auth, "/airaccount/sign-in/verify", {
    method: "POST",
    body: { challengeId, response },
  });
  return { verifyRes, response, challengeId };
}

function completeRegistrationCalls(ctx: TestContext) {
  return ctx.kms.calls.filter((c) => c.path.endsWith("/CompleteRegistration"));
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
    expect(typeof rows[0]!.userHandle).toBe("string");
    expect(rows[0]!.userHandle.length).toBeGreaterThan(0);

    // 响应里不能出现公钥
    const raw = JSON.stringify(verifyRes.data);
    expect(raw).not.toContain("publicKey");
    expect(raw).not.toContain(rows[0]!.publicKey);

    // KMS CompleteRegistration 被调用一次，且带 Origin 头
    const completeCalls = completeRegistrationCalls(ctx);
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

  it("用登记的 Passkey 登录：拿到 set-cookie，get-session 能得到同一用户，且登录过程不调用 KMS", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const sessionUser = await call(ctx.auth, "/get-session", { cookie });
    const userId = (asRecord(asRecord(sessionUser.data).user) as { id: string }).id;

    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const kmsCallsBefore = ctx.kms.calls.length;
    const { verifyRes } = await fullSignIn(ctx, authenticator);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.setCookie).toContain("better-auth.session_token");
    // 登录不调用 KMS
    expect(ctx.kms.calls.length).toBe(kmsCallsBefore);

    const sessionCookie = cookieOf(verifyRes.setCookie);
    const sessionRes = await call(ctx.auth, "/get-session", { cookie: sessionCookie });
    expect(sessionRes.status).toBe(200);
    const sessionData = asRecord(sessionRes.data);
    expect((asRecord(sessionData.user) as { id: string }).id).toBe(userId);
    expect((asRecord(verifyRes.data).user as { id: string }).id).toBe(userId);
  });

  it("同一个 challengeId + response 重放被拒绝（CHALLENGE_NOT_FOUND）", async () => {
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
    expect(replay.status).toBe(400);
    expect(errorCode(replay)).toBe("CHALLENGE_NOT_FOUND");
    expect(ctx.db["airAccountPasskey"]).toHaveLength(1);
  });

  it("origin 为 https://evil.example 的断言被拒绝，不建会话", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const registered = await fullRegister(ctx, cookie, authenticator);
    expect(registered.verifyRes.status).toBe(200);

    const { verifyRes } = await fullSignIn(ctx, authenticator, { origin: "https://evil.example" });
    expect(verifyRes.status).toBe(401);
    expect(errorCode(verifyRes)).toBe("AUTHENTICATION_FAILED");
    expect(verifyRes.setCookie).toBeNull();
  });

  it("同在 aastar.io 下的兄弟子域名（演示站）发来的断言和登记都被拒绝", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const sibling = "https://demo.aastar.io";
    expect(BASE_URL).not.toBe(sibling);

    const rejected = await fullRegister(ctx, cookie, authenticator, { origin: sibling });
    expect(rejected.verifyRes.status).toBe(400);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);

    const registered = await fullRegister(ctx, cookie, authenticator);
    expect(registered.verifyRes.status).toBe(200);
    const { verifyRes } = await fullSignIn(ctx, authenticator, { origin: sibling });
    expect(verifyRes.status).toBe(401);
    expect(verifyRes.setCookie).toBeNull();
  });

  it("rpId 为 evil.example 的断言被拒绝", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const registered = await fullRegister(ctx, cookie, authenticator);
    expect(registered.verifyRes.status).toBe(200);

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
      // challenge 太短（解码后不足 16 字节）
      () =>
        Response.json({
          ChallengeId: "c1",
          Options: {
            rp: { id: "aastar.io" },
            user: { id: "u1" },
            challenge: "AAAA",
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          },
        }),
      // pubKeyCredParams 为空
      () =>
        Response.json({
          ChallengeId: "c1",
          Options: {
            rp: { id: "aastar.io" },
            user: { id: "u1" },
            challenge: Buffer.from("0123456789abcdef").toString("base64url"),
            pubKeyCredParams: [],
          },
        }),
    ]) {
      const ctx = createTestAuth({ kms: { fetch: async () => reply() } });
      const cookie = await signUp(ctx.auth, "ada@example.com");
      const before = ctx.db.verification!.length;
      const res = await registerOptions(ctx.auth, cookie);
      expect(res.status).toBe(502);
      expect(errorCode(res)).toBe("KMS_BEGIN_FAILED");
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
    expect(errorCode(verifyRes)).toBe("KMS_COMPLETE_FAILED");
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
    const accounts = ctx.db["account"] as unknown as { providerId: string }[];
    expect(accounts.filter((a) => a.providerId === "airaccount")).toHaveLength(0);
  });

  it("KMS CompleteRegistration 返回非法结构时 502 KMS_COMPLETE_FAILED，不写库", async () => {
    for (const bad of [null, { KeyId: "", CredentialId: "cred-1" }, { CredentialId: "cred-1" }, "nope"]) {
      const ctx = createTestAuth();
      const cookie = await signUp(ctx.auth, "ada@example.com");
      const authenticator = createSoftAuthenticator();
      const optionsRes = await registerOptions(ctx.auth, cookie);
      const { challengeId, options } = asRecord(optionsRes.data) as {
        challengeId: string;
        options: PublicKeyCredentialCreationOptionsJSON;
      };
      const response = await authenticator.register(options);
      ctx.kms.setNextCompleteReply(bad);
      const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
        method: "POST",
        cookie,
        body: { challengeId, response },
      });
      expect(verifyRes.status).toBe(502);
      expect(errorCode(verifyRes)).toBe("KMS_COMPLETE_FAILED");
      expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
    }
  });

  it("未知凭据登录返回 401 AUTHENTICATION_FAILED", async () => {
    const ctx = createTestAuth();
    const { challengeId } = await signInOptions(ctx.auth);
    const res = await call(ctx.auth, "/airaccount/sign-in/verify", {
      method: "POST",
      body: {
        challengeId,
        response: {
          id: "unknown-credential-id",
          rawId: "unknown-credential-id",
          type: "public-key",
          response: {
            clientDataJSON: Buffer.from(
              JSON.stringify({ type: "webauthn.get", challenge: "x", origin: BASE_URL }),
            ).toString("base64url"),
            authenticatorData: "AAAA",
            signature: "AAAA",
          },
        },
      },
    });
    expect(res.status).toBe(401);
    expect(errorCode(res)).toBe("AUTHENTICATION_FAILED");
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

  it("counter 先 12 后 11：第二个断言失败", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const high = await fullSignIn(ctx, authenticator, { counter: 12 });
    expect(high.verifyRes.status).toBe(200);

    const low = await fullSignIn(ctx, authenticator, { counter: 11 });
    expect(low.verifyRes.status).toBe(401);
    expect(low.verifyRes.setCookie).toBeNull();
  });

  it("并发提交两份相同 counter 的断言只有一个成功", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const first = await signInOptions(ctx.auth);
    const second = await signInOptions(ctx.auth);
    const responseA = await authenticator.authenticate(first.options, { counter: 7 });
    const responseB = await authenticator.authenticate(second.options, { counter: 7 });
    const [resA, resB] = await Promise.all([
      call(ctx.auth, "/airaccount/sign-in/verify", {
        method: "POST",
        body: { challengeId: first.challengeId, response: responseA },
      }),
      call(ctx.auth, "/airaccount/sign-in/verify", {
        method: "POST",
        body: { challengeId: second.challengeId, response: responseB },
      }),
    ]);
    const statuses = [resA.status, resB.status].sort();
    expect(statuses).toEqual([200, 401]);
  });

  it("始终返回 counter 0 的认证器可以正常登录", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const first = await fullSignIn(ctx, authenticator, { counter: 0 });
    expect(first.verifyRes.status).toBe(200);
    const second = await fullSignIn(ctx, authenticator, { counter: 0 });
    expect(second.verifyRes.status).toBe(200);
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

  it("用户 B 拿用户 A 的 register challengeId 去 verify 被拒绝，A 仍能用同一个 challengeId 完成登记", async () => {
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
    const responseB = await authenticatorB.register(options);
    const resB = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie: cookieB,
      body: { challengeId, response: responseB },
    });
    expect(resB.status).toBe(400);
    expect(errorCode(resB)).toBe("CHALLENGE_NOT_FOUND");
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);

    // A 的 challenge 没有被 B 消耗掉，A 可以继续完成登记
    const authenticatorA = createSoftAuthenticator();
    const responseA = await authenticatorA.register(options);
    const resA = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie: cookieA,
      body: { challengeId, response: responseA },
    });
    expect(resA.status).toBe(200);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(1);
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

  it("真实浏览器的登记响应（多带 authenticatorData / publicKey / publicKeyAlgorithm）能通过，且这些派生字段不转发给 KMS", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const optionsRes = await registerOptions(ctx.auth, cookie);
    expect(optionsRes.status).toBe(200);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    expect(options.attestation).toBe("none");
    const response = await authenticator.register(options);
    // @simplewebauthn/browser 的 startRegistration 会附带这些字段，值本身服务端不信任
    const browserLike = {
      ...response,
      response: {
        ...response.response,
        authenticatorData: "AAAA",
        publicKey: "BBBB",
        publicKeyAlgorithm: -7,
      },
    };
    const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie,
      body: { challengeId, response: browserLike },
    });
    expect(verifyRes.status).toBe(200);
    const forwarded = asRecord(asRecord(completeRegistrationCalls(ctx)[0]!.body).Credential);
    const forwardedInner = asRecord(forwarded.response);
    expect(forwardedInner.publicKey).toBeUndefined();
    expect(forwardedInner.authenticatorData).toBeUndefined();
    expect(forwardedInner.attestationObject).toBe(response.response.attestationObject);

    const { verifyRes: signInRes } = await fullSignIn(ctx, authenticator);
    expect(signInRes.status).toBe(200);
  });

  it("clientDataJSON 带 topOrigin 或非布尔 crossOrigin 时登记被拒，且不调用 KMS", async () => {
    for (const extra of [{ topOrigin: "https://evil.example" }, { crossOrigin: "true" }]) {
      const ctx = createTestAuth();
      const cookie = await signUp(ctx.auth, "ada@example.com");
      const authenticator = createSoftAuthenticator();
      const optionsRes = await registerOptions(ctx.auth, cookie);
      const { challengeId, options } = asRecord(optionsRes.data) as {
        challengeId: string;
        options: PublicKeyCredentialCreationOptionsJSON;
      };
      const response = await authenticator.register(options);
      const clientData = JSON.parse(Buffer.from(response.response.clientDataJSON, "base64url").toString("utf8"));
      const tampered = {
        ...response,
        response: {
          ...response.response,
          clientDataJSON: Buffer.from(JSON.stringify({ ...clientData, ...extra })).toString("base64url"),
        },
      };
      const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
        method: "POST",
        cookie,
        body: { challengeId, response: tampered },
      });
      expect(verifyRes.status).toBe(400);
      expect(errorCode(verifyRes)).toBe("REGISTRATION_VERIFICATION_FAILED");
      expect(completeRegistrationCalls(ctx)).toHaveLength(0);
    }
  });

  it("KMS CompleteRegistration 的 Status 为 error 或缺失时 502，不写库", async () => {
    for (const status of ["error", undefined]) {
      const ctx = createTestAuth();
      const cookie = await signUp(ctx.auth, "ada@example.com");
      const authenticator = createSoftAuthenticator();
      const optionsRes = await registerOptions(ctx.auth, cookie);
      const { challengeId, options } = asRecord(optionsRes.data) as {
        challengeId: string;
        options: PublicKeyCredentialCreationOptionsJSON;
      };
      const response = await authenticator.register(options);
      ctx.kms.setNextCompleteReply({ KeyId: "key-1", CredentialId: response.id, ...(status ? { Status: status } : {}) });
      const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
        method: "POST",
        cookie,
        body: { challengeId, response },
      });
      expect(verifyRes.status).toBe(502);
      expect(errorCode(verifyRes)).toBe("KMS_COMPLETE_FAILED");
      expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
    }
  });

  it("宿主的 account.delete.before 否决解绑时，passkey 行保留且仍能登录", async () => {
    const ctx = createTestAuth(undefined, undefined, {
      databaseHooks: {
        account: {
          delete: {
            before: async (account) => (account.providerId === "airaccount" ? false : undefined),
          },
        },
      },
    });
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const { verifyRes } = await fullRegister(ctx, cookie, authenticator);
    expect(verifyRes.status).toBe(200);
    const accounts = ctx.db["account"] as unknown as { id: string; providerId: string }[];
    const airAccount = accounts.find((a) => a.providerId === "airaccount");
    await call(ctx.auth, "/unlink-account", { method: "POST", cookie, body: { accountId: airAccount!.id } });
    expect(ctx.db["airAccountPasskey"]).toHaveLength(1);
    const { verifyRes: signInRes } = await fullSignIn(ctx, authenticator);
    expect(signInRes.status).toBe(200);
  });

  it("解绑 airaccount account 后 passkey 行被删除，不能再登录，status 为空", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const { verifyRes } = await fullRegister(ctx, cookie, authenticator);
    expect(verifyRes.status).toBe(200);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(1);

    const accounts = ctx.db["account"] as unknown as { id: string; providerId: string }[];
    const airAccount = accounts.find((a) => a.providerId === "airaccount");
    expect(airAccount).toBeDefined();
    const unlink = await call(ctx.auth, "/unlink-account", {
      method: "POST",
      cookie,
      body: { accountId: airAccount!.id },
    });
    expect(unlink.status).toBe(200);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);

    const { verifyRes: signInRes } = await fullSignIn(ctx, authenticator);
    expect(signInRes.status).toBe(401);
    expect(errorCode(signInRes)).toBe("AUTHENTICATION_FAILED");
    expect(signInRes.setCookie).toBeNull();

    const statusRes = await call(ctx.auth, "/airaccount/status", { cookie });
    expect(statusRes.status).toBe(200);
    expect(asRecord(statusRes.data).passkeys as unknown[]).toHaveLength(0);
  });

  it("写库失败（account.create 被拒）时整体回滚：500 REGISTRATION_PERSIST_FAILED，无 passkey 行，无法登录", async () => {
    const ctx = createTestAuth(undefined, undefined, {
      databaseHooks: {
        account: {
          create: {
            before: async (account) => (account.providerId === "airaccount" ? false : undefined),
          },
        },
      },
    });
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const { verifyRes } = await fullRegister(ctx, cookie, authenticator);
    expect(verifyRes.status).toBe(500);
    expect(errorCode(verifyRes)).toBe("REGISTRATION_PERSIST_FAILED");
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
    const accounts = ctx.db["account"] as unknown as { providerId: string }[];
    expect(accounts.filter((a) => a.providerId === "airaccount")).toHaveLength(0);

    const { verifyRes: signInRes } = await fullSignIn(ctx, authenticator);
    expect(signInRes.status).toBe(401);
  });

  it("attestation fmt 为 packed 时被拒，且不会调用 KMS CompleteRegistration", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const { verifyRes } = await fullRegister(ctx, cookie, authenticator, { fmt: "packed" });
    expect(verifyRes.status).toBe(400);
    expect(errorCode(verifyRes)).toBe("REGISTRATION_VERIFICATION_FAILED");
    expect(completeRegistrationCalls(ctx)).toHaveLength(0);
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
  });

  it("KMS 重定向（3xx）视为失败：register/options 返回 502，且不会向 Location 发请求", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    ctx.kms.redirectNext("https://evil.example/steal");
    const res = await registerOptions(ctx.auth, cookie);
    expect(res.status).toBe(502);
    expect(errorCode(res)).toBe("KMS_BEGIN_FAILED");
    // 只有发给 fake KMS 的那一次 BeginRegistration 被记录，没有任何请求落到 Location
    expect(ctx.kms.calls).toHaveLength(1);
    expect(ctx.kms.calls[0]!.path.endsWith("/BeginRegistration")).toBe(true);
    expect(JSON.stringify(ctx.kms.calls)).not.toContain("steal");
  });

  it("存下的 kmsEndpoint 与当前配置不同时 register/verify 拒绝（CHALLENGE_NOT_FOUND）", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const optionsRes = await registerOptions(ctx.auth, cookie);
    expect(optionsRes.status).toBe(200);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const response = await authenticator.register(options);

    const verifications = ctx.db["verification"] as unknown as { identifier: string; value: string }[];
    const row = verifications.find((v) => v.identifier.startsWith("airaccount-register:"));
    expect(row).toBeDefined();
    const stored = JSON.parse(row!.value) as Record<string, unknown>;
    stored.kmsEndpoint = "https://other-kms.example";
    row!.value = JSON.stringify(stored);

    const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie,
      body: { challengeId, response },
    });
    expect(verifyRes.status).toBe(400);
    expect(errorCode(verifyRes)).toBe("CHALLENGE_NOT_FOUND");
    expect(completeRegistrationCalls(ctx)).toHaveLength(0);
  });

  it("KMS 返回 residentKey=discouraged 时，浏览器拿到的 options 仍强制 required", async () => {
    const ctx = createTestAuth();
    ctx.kms.setResidentKey("discouraged");
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();

    const optionsRes = await registerOptions(ctx.auth, cookie);
    expect(optionsRes.status).toBe(200);
    const { options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const selection = options.authenticatorSelection as Record<string, unknown>;
    expect(selection.residentKey).toBe("required");
    expect(selection.requireResidentKey).toBe(true);
    expect(selection.userVerification).toBe("required");

    // 用强制后的 options 仍可完成登记
    const { challengeId } = asRecord(optionsRes.data) as { challengeId: string };
    const response = await authenticator.register(options);
    const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie,
      body: { challengeId, response },
    });
    expect(verifyRes.status).toBe(200);
  });

  it("外层 id 与 rawId 不一致（withMismatchedId）被拒，且不调用 KMS", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const optionsRes = await registerOptions(ctx.auth, cookie);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const response = await authenticator.register(options);
    const mismatched = withMismatchedId(response, "some-other-id");
    const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie,
      body: { challengeId, response: mismatched },
    });
    expect(verifyRes.status).toBe(400);
    expect(errorCode(verifyRes)).toBe("REGISTRATION_VERIFICATION_FAILED");
    expect(completeRegistrationCalls(ctx)).toHaveLength(0);
  });

  it("transports 不是字符串数组被拒", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const optionsRes = await registerOptions(ctx.auth, cookie);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const response = await authenticator.register(options);
    (response.response as { transports: unknown }).transports = "internal";
    const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie,
      body: { challengeId, response },
    });
    expect(verifyRes.status).toBe(400);
    expect(completeRegistrationCalls(ctx)).toHaveLength(0);
  });

  it("重复 credentialId 返回与验证失败相同的 400 REGISTRATION_VERIFICATION_FAILED", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const sessionUser = await call(ctx.auth, "/get-session", { cookie });
    const userId = (asRecord(asRecord(sessionUser.data).user) as { id: string }).id;
    const authenticator = createSoftAuthenticator();
    const optionsRes = await registerOptions(ctx.auth, cookie);
    const { challengeId, options } = asRecord(optionsRes.data) as {
      challengeId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    };
    const response = await authenticator.register(options);

    // 模拟该 credentialId 已被登记
    (ctx.db["airAccountPasskey"] as unknown[]).push({
      id: "dup-row",
      userId,
      credentialId: response.id,
      publicKey: "cHVia2V5",
      counter: 0,
      transports: null,
      userHandle: "u",
      kmsEndpoint: "https://kms.aastar.io",
      kmsKeyId: "key-dup",
      address: null,
      chainId: null,
      createdAt: new Date(),
    });

    const verifyRes = await call(ctx.auth, "/airaccount/register/verify", {
      method: "POST",
      cookie,
      body: { challengeId, response },
    });
    expect(verifyRes.status).toBe(400);
    expect(errorCode(verifyRes)).toBe("REGISTRATION_VERIFICATION_FAILED");
    expect(completeRegistrationCalls(ctx)).toHaveLength(0);
  });

  it("注册时 crossOrigin=true 被拒", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    const { verifyRes } = await fullRegister(ctx, cookie, authenticator, { crossOrigin: true });
    expect(verifyRes.status).toBe(400);
    expect(errorCode(verifyRes)).toBe("REGISTRATION_VERIFICATION_FAILED");
    expect(ctx.db["airAccountPasskey"]).toHaveLength(0);
  });

  it("登录时 crossOrigin=true 被拒", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const { verifyRes } = await fullSignIn(ctx, authenticator, { crossOrigin: true });
    expect(verifyRes.status).toBe(401);
    expect(verifyRes.setCookie).toBeNull();
  });

  it("登录时 userHandle 被换掉或省略都 401", async () => {
    const ctx = createTestAuth();
    const cookie = await signUp(ctx.auth, "ada@example.com");
    const authenticator = createSoftAuthenticator();
    await fullRegister(ctx, cookie, authenticator);

    const swapped = await fullSignIn(ctx, authenticator, { userHandle: "someone-else" });
    expect(swapped.verifyRes.status).toBe(401);
    expect(swapped.verifyRes.setCookie).toBeNull();

    const omitted = await fullSignIn(ctx, authenticator, { userHandle: null });
    expect(omitted.verifyRes.status).toBe(401);
    expect(omitted.verifyRes.setCookie).toBeNull();
  });

  it("airAccountWalletClaims：无 wallet scope 或未绑定返回 {}，有则返回地址", async () => {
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
      userHandle: "handle-1",
      kmsEndpoint: "https://kms.aastar.io",
      kmsKeyId: "key-1",
      address: "0x1234567890abcdef",
      chainId: 1,
      createdAt: new Date(),
    });

    const claims = airAccountWalletClaims(() => ctx.auth);
    // 没有 airaccount 的 account 绑定（例如已解绑）时不给地址
    await expect(claims({ user: { id: userId }, scopes: [WALLET_SCOPE] })).resolves.toEqual({});
    (ctx.db["account"] as unknown as Record<string, unknown>[]).push({
      id: "acct-1",
      userId,
      accountId: "cred-1",
      providerId: "airaccount",
      createdAt: new Date(),
      updatedAt: new Date(),
    });
    await expect(claims({ user: { id: userId }, scopes: ["openid", "profile"] })).resolves.toEqual({});
    await expect(claims({ user: { id: userId }, scopes: [WALLET_SCOPE] })).resolves.toEqual({
      wallet_address: "0x1234567890abcdef",
      chain_id: 1,
    });
    await expect(claims({ user: { id: "no-such-user" }, scopes: [WALLET_SCOPE] })).resolves.toEqual({});
  });

  it("启动校验：origins 为空 / http 非 localhost / kms.endpoint 非 https / kms.origin 不在 origins 里 抛错", () => {
    expect(() => airAccount({ origins: [] })).toThrow();
    expect(() => airAccount({ origins: ["http://example.com"] })).toThrow();
    expect(() => airAccount({ origins: ["https://cos72.aastar.io"], kms: { endpoint: "http://kms.example.com" } })).toThrow();
    expect(() => airAccount({ rpId: "localhost", origins: ["https://localhost:8443"] })).not.toThrow();
    expect(() => airAccount({ origins: ["https://cos72.aastar.io/passport"] })).toThrow(/bare origin/);
    expect(() => airAccount({ origins: ["https://4seas.xyz"] })).toThrow(/rpId/);
    expect(() => airAccount({ origins: ["https://evil-aastar.io"] })).toThrow(/rpId/);
    expect(() =>
      airAccount({ origins: ["https://cos72.aastar.io"], kms: { origin: "https://other.example" } }),
    ).toThrow(/kms\.origin/);
    expect(() =>
      airAccount({ origins: ["https://cos72.aastar.io"], kms: { origin: "https://cos72.aastar.io" } }),
    ).not.toThrow();
  });
});
