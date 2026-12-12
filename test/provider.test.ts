import { createServer, type Server } from "node:http";
import { betterAuth } from "better-auth";
import { memoryAdapter, type MemoryDB } from "better-auth/adapters/memory";
import { genericOAuth } from "better-auth/plugins";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AIRACCOUNT_ISSUER,
  AIRACCOUNT_PLACEHOLDER_EMAIL_DOMAIN,
  airAccountProvider,
  airAccountWalletFromAccount,
  airAccountWalletFromIdToken,
} from "../src/provider.js";

const SECRET = "test-secret-test-secret-test-secret-32";
const ADDRESS = "0x1234567890abcdef1234567890ABCDEF12345678";
const EMAIL = `c8dba4411da98544955c68be8960536a@${AIRACCOUNT_PLACEHOLDER_EMAIL_DOMAIN}`;

describe("airAccountProvider", () => {
  const issuers: Server[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    await Promise.all(issuers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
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
    expect(config.overrideUserInfo).toBe(true);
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

  it("is accepted by genericOAuth and the sign-in URL targets the issuer authorize endpoint", async () => {
    const issuer = await startIssuer(issuers);
    const db: MemoryDB = { user: [], session: [], account: [], verification: [] };
    const auth = betterAuth({
      baseURL: "http://localhost:5299",
      secret: SECRET,
      database: memoryAdapter(db),
      emailAndPassword: { enabled: false },
      plugins: [
        genericOAuth({
          config: [airAccountProvider({ clientId: "airaccount-demo-web", issuer: issuer.origin })],
        }),
      ],
    });

    // better-auth 1.7 registers generic OAuth on `/sign-in/social`
    // (`provider`). 1.6 used `/sign-in/oauth2` (`providerId`); try that first.
    const oauth2 = await call(auth, "/sign-in/oauth2", {
      providerId: "airaccount",
      callbackURL: "/",
      disableRedirect: true,
    });
    const social = await call(auth, "/sign-in/social", {
      provider: "airaccount",
      callbackURL: "/",
      disableRedirect: true,
    });
    const hit = oauth2.status === 200 ? oauth2 : social;
    expect(hit.status).toBe(200);
    const url = new URL(stringField(hit.data, "url"));
    expect(`${url.origin}${url.pathname}`).toBe(`${issuer.origin}/authorize`);
    expect(url.searchParams.get("client_id")).toBe("airaccount-demo-web");
    expect(url.searchParams.get("scope")?.split(" ")).toEqual(expect.arrayContaining(["openid", "wallet"]));
  });
});

function unsignedJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.`;
}

function stringField(data: unknown, key: string): string {
  expect(data).toBeTypeOf("object");
  const value = (data as Record<string, unknown>)[key];
  expect(typeof value).toBe("string");
  return value as string;
}

async function call(
  auth: { handler: (request: Request) => Promise<Response> },
  path: string,
  body: Record<string, unknown>,
): Promise<{ status: number; data: unknown }> {
  const response = await auth.handler(
    new Request(`http://localhost:5299/api/auth${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5299" },
      body: JSON.stringify(body),
    }),
  );
  const text = await response.text();
  let data: unknown = text;
  try {
    data = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: response.status, data };
}

function startIssuer(issuers: Server[]): Promise<{ origin: string }> {
  const server = createServer((req, res) => {
    const path = req.url?.split("?")[0];
    const address = server.address();
    const port = address && typeof address === "object" ? address.port : 0;
    const origin = `http://127.0.0.1:${port}`;
    if (path !== "/.well-known/openid-configuration") {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        issuer: origin,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        userinfo_endpoint: `${origin}/userinfo`,
        jwks_uri: `${origin}/jwks`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
      }),
    );
  });
  issuers.push(server);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = address && typeof address === "object" ? address.port : 0;
      resolve({ origin: `http://127.0.0.1:${port}` });
    });
  });
}
