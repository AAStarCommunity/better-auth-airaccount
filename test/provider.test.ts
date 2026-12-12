import { generateKeyPairSync, sign } from "node:crypto";
import type { AuthContext, GenericEndpointContext } from "@better-auth/core";
import { runWithEndpointContext } from "@better-auth/core/context";
import { betterAuth, type Account } from "better-auth";
import { createAuthClient } from "better-auth/client";
import { memoryAdapter, type MemoryDB } from "better-auth/adapters/memory";
import { parseAdditionalUserInputFromProviderProfile, parseUserInput } from "better-auth/db";
import { genericOAuth } from "better-auth/plugins";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AIRACCOUNT_ISSUER,
  AIRACCOUNT_PLACEHOLDER_EMAIL_DOMAIN,
  airAccountProvider,
  airAccountWalletFromAccount,
  airAccountWalletFromIdToken,
  isAirAccountPlaceholderEmail,
} from "../src/provider.js";

const SECRET = "test-secret-test-secret-test-secret-32";
const ADDRESS = "0x1234567890abcdef1234567890ABCDEF12345678";
const EMAIL = `c8dba4411da98544955c68be8960536a@${AIRACCOUNT_PLACEHOLDER_EMAIL_DOMAIN}`;

describe("airAccountProvider", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("does not import the passkey server plugin", () => {
    const source = readFileSync(new URL("../src/provider.ts", import.meta.url), "utf8");
    expect(source).not.toContain("@simplewebauthn");
    expect(source).not.toMatch(/from\s+["']\.\/(index|client|validate)/);
  });

  it("uses the production issuer, openid+wallet, and pkce by default", () => {
    const config = airAccountProvider({ clientId: "web" });
    expect(config.providerId).toBe("airaccount");
    expect(config.discoveryUrl).toBe(`${AIRACCOUNT_ISSUER}/.well-known/openid-configuration`);
    expect(config.scopes).toEqual(["openid", "wallet"]);
    expect(config.pkce).toBe(true);
    expect(config.requireIdTokenVerification).toBe(true);
    expect(config.overrideUserInfo).toBeUndefined();
    expect(config.clientId).toBe("web");
    expect(config.clientSecret).toBeUndefined();
    expect(config.redirectURI).toBeUndefined();
  });

  it("does not allow callers to turn off ID token verification", () => {
    const options = { clientId: "web", requireIdTokenVerification: false };
    const config = airAccountProvider(options);
    expect(Reflect.set(config, "requireIdTokenVerification", false)).toBe(false);
    expect(config.requireIdTokenVerification).toBe(true);
  });

  it.each([
    ["omits the JWKS URI", () => Response.json({
      issuer: AIRACCOUNT_ISSUER,
      authorization_endpoint: `${AIRACCOUNT_ISSUER}/authorize`,
      token_endpoint: `${AIRACCOUNT_ISSUER}/token`,
      id_token_signing_alg_values_supported: ["RS256"],
    })],
    ["redirects across origins", () => Response.redirect("https://other.example/discovery")],
  ] as const)("does not register a provider when discovery %s", async (_, response) => {
    const discovery = vi.spyOn(globalThis, "fetch").mockImplementation(async () => response());
    const auth = betterAuth({
      baseURL: "http://localhost:5299",
      secret: SECRET,
      logger: { disabled: true },
      database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
      plugins: [genericOAuth({ config: [airAccountProvider({ clientId: "web" })] })],
    });
    const context = await auth.$context;
    expect(discovery).toHaveBeenCalledOnce();
    const [url, init] = discovery.mock.calls[0]!;
    expect(String(url)).toBe(`${AIRACCOUNT_ISSUER}/.well-known/openid-configuration`);
    expect(init?.redirect).toBe("manual");
    expect(context.socialProviders).toHaveLength(0);
  });

  it.each(["?tenant=other", "#fragment", "?", "#"])("rejects an issuer with %s", (suffix) => {
    expect(() => airAccountProvider({ clientId: "c", issuer: AIRACCOUNT_ISSUER + suffix })).toThrow(/query or fragment/);
  });

  it("requires an exact iss match against the normalized configured issuer", async () => {
    const issuer = "https://example.com/realm";
    const config = airAccountProvider({ clientId: "c", issuer: issuer + "/" });
    for (const iss of [undefined, AIRACCOUNT_ISSUER, issuer + "/", issuer + " ", issuer.toUpperCase()]) {
      expect(await config.getUserInfo!({ idToken: unsignedJwt({ iss, sub: "user-1" }) })).toBeNull();
    }
    expect(await config.getUserInfo!({ idToken: unsignedJwt({ iss: issuer, sub: "user-1" }) })).toMatchObject({ sub: "user-1" });
  });

  it("strips a trailing slash and allows http only for localhost and 127.0.0.1", () => {
    expect(airAccountProvider({ clientId: "c", issuer: "https://passport.aastar.io/" }).discoveryUrl).toBe(
      "https://passport.aastar.io/.well-known/openid-configuration",
    );
    expect(airAccountProvider({ clientId: "c", issuer: "https://example.com/realms/air/" }).discoveryUrl).toBe(
      "https://example.com/realms/air/.well-known/openid-configuration",
    );
    expect(airAccountProvider({ clientId: "c", issuer: "http://localhost:8787/" }).discoveryUrl).toBe(
      "http://localhost:8787/.well-known/openid-configuration",
    );
    expect(airAccountProvider({ clientId: "c", issuer: "http://127.0.0.1:8787" }).discoveryUrl).toBe(
      "http://127.0.0.1:8787/.well-known/openid-configuration",
    );
    expect(() => airAccountProvider({ clientId: "c", issuer: "http://evil.example" })).toThrow(/https/);
    expect(() => airAccountProvider({ clientId: "c", issuer: "http://localhost.evil.example" })).toThrow(/https/);
    expect(() => airAccountProvider({ clientId: "c", issuer: "ftp://passport.aastar.io" })).toThrow(/https/);
    expect(() => airAccountProvider({ clientId: "c", issuer: "not a url" })).toThrow(/https/);
    for (const issuer of ["https://passport.aastar.io?x=1", "https://passport.aastar.io#a", "https://passport.aastar.io?", "https://passport.aastar.io#"]) {
      expect(() => airAccountProvider({ clientId: "c", issuer })).toThrow(/query or fragment/);
    }
    expect(() => airAccountProvider({ clientId: "c", issuer: "https://user:pw@passport.aastar.io" })).toThrow(/credentials/);
  });

  it("keeps custom scopes, secret, redirect, and pkce", () => {
    const config = airAccountProvider({
      clientId: "c",
      clientSecret: "secret",
      scopes: ["openid", "profile"],
      redirectURI: "https://app.example/callback",
      pkce: false,
    });
    expect(config.scopes).toEqual(["openid", "profile"]);
    expect(config.clientSecret).toBe("secret");
    expect(config.redirectURI).toBe("https://app.example/callback");
    expect(config.pkce).toBe(false);
  });

  it("maps a profile that has sub and wallet claims but no email", async () => {
    const config = airAccountProvider({ clientId: "c" });
    expect(config.mapProfileToUser).toBeTypeOf("function");
    const mapped = await config.mapProfileToUser!({
      sub: "user-1",
      emailVerified: false,
      wallet_address: ADDRESS,
      chain_id: 8453,
    });
    expect(mapped.email).toBe(EMAIL);
    expect(mapped.emailVerified).toBe(false);
    expect(mapped.walletAddress).toBe(ADDRESS);
    expect(mapped.chainId).toBe("8453");
    expect(mapped.name).toBe(ADDRESS);
  });

  it("hashes the issuer and original case-sensitive subject into a stable lowercase mailbox", async () => {
    async function email(sub: string, issuer = AIRACCOUNT_ISSUER) {
      const config = airAccountProvider({ clientId: "c", issuer });
      const profile = await config.getUserInfo!({ idToken: unsignedJwt({ iss: issuer, sub, email_verified: true }) });
      expect(profile?.email).toMatch(/^[a-f0-9]{32}@airaccount\.invalid$/);
      expect(profile?.emailVerified).toBe(false);
      expect((await config.mapProfileToUser!(profile!)).email).toBe(profile?.email);
      return profile?.email;
    }
    expect(await email("user-1")).toBe(EMAIL);
    expect(await email("User-1")).not.toBe(EMAIL);
    expect(await email("user-1", "https://example.com")).not.toBe(EMAIL);
    expect(await email("sub / +")).toBe(await email("sub / +"));
  });

  it("recognizes the whole placeholder domain without matching lookalikes", () => {
    expect(isAirAccountPlaceholderEmail(EMAIL)).toBe(true);
    expect(isAirAccountPlaceholderEmail(" other@AIRACCOUNT.INVALID ")).toBe(true);
    expect(isAirAccountPlaceholderEmail("other@sub.airaccount.invalid")).toBe(false);
    expect(isAirAccountPlaceholderEmail("other@airaccount.invalid.example")).toBe(false);
    expect(isAirAccountPlaceholderEmail("other@example.com")).toBe(false);
  });

  it("never marks an email verified or accepts a supplied reserved mailbox", async () => {
    const config = airAccountProvider({ clientId: "c" });
    for (const email of ["user@example.com", "other@AIRACCOUNT.INVALID"]) {
      const idToken = unsignedJwt({ iss: AIRACCOUNT_ISSUER, sub: "user-1", email, email_verified: true });
      const profile = await config.getUserInfo!({ idToken });
      expect(profile?.emailVerified).toBe(false);
      expect((await config.mapProfileToUser!({ ...profile!, emailVerified: true })).emailVerified).toBe(false);
      if (email.includes("AIRACCOUNT")) expect(profile?.email).toBe(EMAIL);
    }
  });

  it("reads the same wallet claims from the account id_token", async () => {
    const config = airAccountProvider({ clientId: "c" });
    const idToken = unsignedJwt({ iss: AIRACCOUNT_ISSUER, sub: "user-1", wallet_address: ADDRESS, chain_id: "8453" });
    const info = await config.getUserInfo?.({ idToken });
    expect(info?.email).toBe(EMAIL);
    expect(info?.emailVerified).toBe(false);
    expect(airAccountWalletFromIdToken(idToken)).toEqual({ walletAddress: ADDRESS, chainId: "8453" });
    expect(airAccountWalletFromAccount({ providerId: "airaccount", idToken })).toEqual({ walletAddress: ADDRESS, chainId: "8453" });
    expect(airAccountWalletFromAccount({ providerId: "other", idToken })).toBeNull();
    expect(airAccountWalletFromAccount({ idToken })).toBeNull();
    expect(airAccountWalletFromAccount({})).toBeNull();
    expect(airAccountWalletFromIdToken("not-a-jwt")).toBeNull();
  });

  it("explicitly clears missing and malformed wallet fields independently", async () => {
    const config = airAccountProvider({ clientId: "c" });
    const mapped = await config.mapProfileToUser!({ sub: "user-1", emailVerified: false });
    expect(mapped).toMatchObject({ walletAddress: null, chainId: null });
    for (const wallet_address of ["0xabc", ADDRESS + "f", ADDRESS.slice(2), ADDRESS.slice(0, -1) + "g", " " + ADDRESS]) {
      expect(airAccountWalletFromIdToken(unsignedJwt({ wallet_address, chain_id: 1 }))).toEqual({ walletAddress: null, chainId: "1" });
    }
    for (const chain_id of [0, -1, 1.5, "0", "-1", "1.5", "1e3", " 1", true]) {
      expect(airAccountWalletFromIdToken(unsignedJwt({ wallet_address: ADDRESS, chain_id }))).toEqual({ walletAddress: ADDRESS, chainId: null });
    }
  });

  it("preserves the local profile and syncs wallet changes on the second AirAccount callback", async () => {
    const { auth, signIn } = createRelyingParty();
    const first = await signIn({ sub: "user-1", wallet_address: ADDRESS, chain_id: 1 });
    expect(isAirAccountPlaceholderEmail(first.email)).toBe(true);
    expect(first).toMatchObject({ emailVerified: false, walletAddress: ADDRESS, chainId: "1" });

    await (await auth.$context).internalAdapter.updateUser(first.id, LOCAL_PROFILE);
    const nextAddress = "0xabcdef0123456789abcdef0123456789abcdef01";
    const second = await signIn({ sub: "user-1", wallet_address: nextAddress, chain_id: 8453 });
    expect(second).toMatchObject({
      id: first.id,
      ...LOCAL_PROFILE,
      walletAddress: nextAddress,
      chainId: "8453",
    });
  });

  it("links AirAccount explicitly and signs back into the same user without changing their email", async () => {
    const { db, localUser, callback, signIn } = createRelyingParty();
    const { id, cookie } = await localUser();
    const link = await callback({ sub: "linked" }, cookie);
    expect(link.headers.get("location")).toBe(DONE);
    expect(db.account).toContainEqual(expect.objectContaining({ providerId: "airaccount", accountId: "linked", userId: id }));
    expect(db.user).toMatchObject([{ id, ...LOCAL_PROFILE }]);

    // The new browser sends no local session cookie.
    expect(await signIn({ sub: "linked" })).toMatchObject({ id, ...LOCAL_PROFILE });
    expect(db.user).toHaveLength(1);
  });

  it("rejects implicit linking when a different AirAccount subject claims the same email", async () => {
    const { db, localUser, callback } = createRelyingParty();
    const { id } = await localUser();
    const sessions = db.session!.length;
    const rejected = await callback({ sub: "stranger", email: LOCAL_PROFILE.email });
    expect(new URL(rejected.headers.get("location")!).searchParams.get("error")).toBe("account_not_linked");
    expect(db.user).toMatchObject([{ id, ...LOCAL_PROFILE }]);
    expect(db.account).toMatchObject([{ providerId: "credential", userId: id }]);
    expect(db.session).toHaveLength(sessions);
  });

  it("protects demo fields from input and syncs account creation and subsequent logins", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({
      issuer: AIRACCOUNT_ISSUER,
      authorization_endpoint: `${AIRACCOUNT_ISSUER}/authorize`,
      token_endpoint: `${AIRACCOUNT_ISSUER}/token`,
      jwks_uri: `${AIRACCOUNT_ISSUER}/jwks`,
      id_token_signing_alg_values_supported: ["RS256"],
    }));
    const { auth } = await import("../demo/rp/auth.js");
    const context = await auth.$context;
    const wallet = { walletAddress: ADDRESS, chainId: "8453" };
    for (const [key, value] of Object.entries(wallet)) {
      expect(() => parseUserInput(context.options, { [key]: value }, "update")).toThrow(/not allowed/);
    }
    expect(parseAdditionalUserInputFromProviderProfile(context.options, wallet, "create")).toEqual({});
    expect(parseAdditionalUserInputFromProviderProfile(context.options, wallet, "update")).toEqual({});

    // Exercise the persistence hooks after the OAuth verification boundary.
    const adapter = context.internalAdapter;
    const claims = { iss: AIRACCOUNT_ISSUER, sub: "user-1" };
    await runWithEndpointContext({ context: context as unknown as AuthContext, path: "/callback/:id" }, async () => {
      const { user, account } = await adapter.createOAuthUser(
        { name: "User", email: EMAIL, emailVerified: false },
        { providerId: "airaccount", accountId: claims.sub, idToken: unsignedJwt({ ...claims, wallet_address: ADDRESS, chain_id: 8453 }) },
      );
      expect(await adapter.findUserById(user.id)).toMatchObject(wallet);
      await adapter.updateAccount(account.id, { idToken: unsignedJwt(claims) });
      expect(await adapter.findUserById(user.id)).toMatchObject({ walletAddress: null, chainId: null });
    });
  });
});

function unsignedJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.`;
}

const BASE_URL = "https://rp.example";
const DONE = `${BASE_URL}/done`;
const ISSUER = "https://issuer.example";
const LOCAL_PROFILE = { email: "real@example.com", emailVerified: true, name: "Alice" };

type Claims = { sub: string; email?: string; wallet_address?: string; chain_id?: number };

function mockIssuer() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "test", alg: "ES256" };
  let idToken: string;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    switch (url) {
      case `${ISSUER}/.well-known/openid-configuration`:
        return Response.json({
          issuer: ISSUER,
          authorization_endpoint: `${ISSUER}/authorize`,
          token_endpoint: `${ISSUER}/token`,
          jwks_uri: `${ISSUER}/jwks`,
          id_token_signing_alg_values_supported: ["ES256"],
        });
      case `${ISSUER}/jwks`:
        return Response.json({ keys: [jwk] });
      case `${ISSUER}/token`:
        return Response.json({ access_token: "test-access", token_type: "Bearer", id_token: idToken });
      default:
        throw new Error(`Unexpected fetch: ${url}`);
    }
  });

  return (claims: Claims, nonce: string) => {
    const iat = Math.floor(Date.now() / 1000);
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const header = encode({ alg: jwk.alg, kid: jwk.kid });
    const payload = encode({ iss: ISSUER, aud: "web", iat, exp: iat + 300, nonce, ...claims });
    const data = `${header}.${payload}`;
    const signature = sign("sha256", Buffer.from(data), { key: privateKey, dsaEncoding: "ieee-p1363" });
    idToken = `${data}.${signature.toString("base64url")}`;
  };
}

// Exercise the README's server-side hooks with read-only user fields.
async function syncWallet(account: Account, ctx: GenericEndpointContext | null) {
  if (!ctx || !["/callback/:id", "/sign-in/social", "/link-social"].includes(ctx.path)) return;
  const wallet = airAccountWalletFromAccount(account);
  if (wallet) await ctx.context.internalAdapter.updateUser(account.userId, wallet);
}

function cookies(headers: Headers) {
  return headers.getSetCookie().map((cookie) => cookie.split(";")[0]).join("; ");
}

function createRelyingParty() {
  const issueToken = mockIssuer();
  const db: MemoryDB = { user: [], session: [], account: [], verification: [] };
  const auth = betterAuth({
    baseURL: BASE_URL,
    secret: SECRET,
    logger: { disabled: true },
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    account: {
      accountLinking: {
        trustedProviders: ["airaccount"],
        disableImplicitLinking: true,
        allowDifferentEmails: true,
      },
    },
    user: {
      additionalFields: {
        walletAddress: { type: "string", required: false, input: false },
        chainId: { type: "string", required: false, input: false },
      },
    },
    databaseHooks: {
      account: { create: { after: syncWallet }, update: { after: syncWallet } },
    },
    plugins: [genericOAuth({ config: [airAccountProvider({ clientId: "web", issuer: ISSUER })] })],
  });

  async function localUser() {
    const { headers, response: { user } } = await auth.api.signUpEmail({
      body: { email: LOCAL_PROFILE.email, name: LOCAL_PROFILE.name, password: "test-password" },
      returnHeaders: true,
    });
    await (await auth.$context).internalAdapter.updateUser(user.id, { emailVerified: true });
    return { id: user.id, cookie: cookies(headers) };
  }

  async function callback(claims: Claims, linkCookie?: string) {
    let stateCookie = "";
    const client = createAuthClient({
      baseURL: BASE_URL,
      fetchOptions: {
        headers: { origin: BASE_URL, cookie: linkCookie ?? "" },
        customFetchImpl: async (url, init) => {
          const response = await auth.handler(new Request(url, init));
          stateCookie = cookies(response.headers);
          return response;
        },
      },
    });
    const options = { provider: "airaccount", callbackURL: DONE, disableRedirect: true };
    const result = linkCookie ? await client.linkSocial(options) : await client.signIn.social(options);
    expect(result.error).toBeNull();
    const url = new URL(result.data!.url!);
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/authorize`);
    expect(url.searchParams.get("client_id")).toBe("web");
    expect(url.searchParams.get("scope")?.split(" ")).toEqual(expect.arrayContaining(["openid", "wallet"]));
    expect(url.searchParams.get("redirect_uri")).toBe(`${BASE_URL}/api/auth/callback/airaccount`);
    expect(url.searchParams.get("nonce")).toBeTruthy();
    issueToken(claims, url.searchParams.get("nonce")!);
    const redirect = new URL(url.searchParams.get("redirect_uri")!);
    redirect.searchParams.set("state", url.searchParams.get("state")!);
    redirect.searchParams.set("code", "test-code");
    const response = await auth.handler(new Request(redirect, {
      headers: { cookie: [linkCookie, stateCookie].filter(Boolean).join("; ") },
    }));
    expect(response.status).toBe(302);
    return response;
  }

  async function signIn(claims: Claims) {
    const response = await callback(claims);
    expect(response.headers.get("location")).toBe(DONE);
    const session = await auth.api.getSession({ headers: new Headers({ cookie: cookies(response.headers) }) });
    expect(session).not.toBeNull();
    return session!.user;
  }

  return { auth, db, localUser, callback, signIn };
}
