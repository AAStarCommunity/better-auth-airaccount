import type { GenericOAuthConfig, GenericOAuthUserInfo } from "better-auth/plugins/generic-oauth";
import type { OAuth2Tokens, OAuthMappedUser } from "@better-auth/core/oauth2";

/**
 * Production AirAccount issuer (Passport).
 * Local demos override this with `http://localhost:8787`.
 */
export const AIRACCOUNT_ISSUER = "https://passport.aastar.io";

/**
 * Domain of the synthetic mailbox used when Passport does not assert an email.
 * `.invalid` is reserved by RFC 2606, so the address is never deliverable.
 */
export const AIRACCOUNT_PLACEHOLDER_EMAIL_DOMAIN = "airaccount.invalid";

/** Reserve the entire placeholder domain on other sign-up and email-change paths. */
export function isAirAccountPlaceholderEmail(email: string): boolean {
  return email.trim().toLowerCase().endsWith(`@${AIRACCOUNT_PLACEHOLDER_EMAIL_DOMAIN}`);
}

const DEFAULT_SCOPES = ["openid", "wallet"] as const;

export interface AirAccountProviderOptions {
  clientId: string;
  clientSecret?: string;
  /** Defaults to {@link AIRACCOUNT_ISSUER}. Trailing slashes are removed. */
  issuer?: string;
  /** Defaults to `openid` and `wallet`. */
  scopes?: string[];
  redirectURI?: string;
  /** Defaults to `true` (OAuth 2.1 authorization-code + PKCE). */
  pkce?: boolean;
}

/** Wallet claims carried by an AirAccount id_token. Phase 1 tokens omit both. */
export interface AirAccountWallet {
  walletAddress: string | null;
  chainId: string | null;
}

/**
 * Relying-party provider for `genericOAuth`, the same shape as the built-in
 * `keycloak` / `okta` helpers. Register it until Better Auth ships a built-in
 * `airaccount` provider; then drop this helper and keep `providerId`.
 *
 * Passport id_tokens contain `sub` and, when the `wallet` scope is granted,
 * optional `wallet_address` / `chain_id`. They do not contain `email`.
 * generic OAuth's default userinfo path only accepts an id_token when both
 * `sub` and `email` are present, and the sign-in route then rejects a user
 * with no email (`USER_EMAIL_NOT_FOUND`). This helper therefore reads the
 * id_token itself and, when no email claim exists, assigns the stable
 * placeholder derived from the issuer and original case-sensitive subject.
 * This provider always reports `emailVerified: false`.
 */
export function airAccountProvider(options: AirAccountProviderOptions): Readonly<GenericOAuthConfig<"airaccount">> {
  const issuer = normalizeIssuer(options.issuer ?? AIRACCOUNT_ISSUER);
  return Object.freeze({
    providerId: "airaccount",
    discoveryUrl: `${issuer}/.well-known/openid-configuration`,
    // In Better Auth 1.7.28 setting headers restricts discovery redirects to the same origin.
    discoveryHeaders: { Accept: "application/json" },
    requireIdTokenVerification: true,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    scopes: options.scopes ? [...options.scopes] : [...DEFAULT_SCOPES],
    redirectURI: options.redirectURI,
    pkce: options.pkce ?? true,
    getUserInfo: (tokens) => getUserInfo(tokens, issuer),
    mapProfileToUser: (profile) => mapProfileToUser(profile, issuer),
  } satisfies GenericOAuthConfig<"airaccount">);
}

/**
 * Read `wallet_address` / `chain_id` from an AirAccount id_token.
 *
 * Better Auth stores that token on the account row (`account.idToken`) for
 * `providerId: "airaccount"`. This does not verify the signature — pass only
 * a token the library already accepted at sign-in. See demo/rp/auth.ts for
 * server-side synchronization of read-only user fields.
 */
export function airAccountWalletFromIdToken(idToken: string): AirAccountWallet | null {
  const claims = decodeJwtPayload(idToken);
  if (!claims) return null;
  return walletFromClaims(claims);
}

/** Same as {@link airAccountWalletFromIdToken} for an `account` row. */
export function airAccountWalletFromAccount(account: { providerId?: string; idToken?: string | null }): AirAccountWallet | null {
  if (account.providerId !== "airaccount" || !account.idToken) return null;
  return airAccountWalletFromIdToken(account.idToken);
}

function normalizeIssuer(issuer: string): string {
  // URL.search and URL.hash both hide empty delimiters.
  if (/[?#]/.test(issuer)) throw new Error("AirAccount issuer must not contain a query or fragment");
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    throw new Error(`AirAccount issuer must be an https URL (http is only allowed for localhost and 127.0.0.1): ${issuer}`);
  }
  const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new Error(`AirAccount issuer must be https (http is only allowed for localhost and 127.0.0.1): ${issuer}`);
  }
  if (url.username !== "" || url.password !== "") {
    throw new Error(`AirAccount issuer must not contain credentials: ${issuer}`);
  }
  const path = url.pathname.replace(/\/+$/, "");
  const suffix = path === "" || path === "/" ? "" : path;
  return `${url.origin}${suffix}`;
}

async function getUserInfo(tokens: OAuth2Tokens, issuer: string): Promise<GenericOAuthUserInfo | null> {
  if (!tokens.idToken) return null;
  const claims = decodeJwtPayload(tokens.idToken);
  // genericOAuth has already checked this same iss against the discovery issuer.
  if (!claims || claims.iss !== issuer) return null;
  const sub = claims.sub;
  if (typeof sub !== "string" || !sub.trim()) return null;
  const wallet = walletFromClaims(claims);
  const name = displayName(claims, wallet, sub);
  return {
    sub,
    name,
    email: await emailForSubject(claims, issuer, sub),
    emailVerified: false,
    wallet_address: wallet.walletAddress,
    chain_id: wallet.chainId,
  };
}

async function mapProfileToUser(profile: GenericOAuthUserInfo, issuer: string): Promise<OAuthMappedUser> {
  const sub = typeof profile.sub === "string" ? profile.sub : stringClaim(profile.id);
  const wallet = walletFromClaims(profile);
  return {
    name: displayName(profile, wallet, sub),
    email: sub ? await emailForSubject(profile, issuer, sub) : undefined,
    emailVerified: false,
    walletAddress: wallet.walletAddress,
    chainId: wallet.chainId,
  };
}

async function emailForSubject(profile: Record<string, unknown>, issuer: string, sub: string): Promise<string> {
  const claimed = stringClaim(profile.email);
  if (claimed && !isAirAccountPlaceholderEmail(claimed)) return claimed;
  const bytes = new TextEncoder().encode(`${issuer}\n${sub}`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const local = Array.from(new Uint8Array(digest, 0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${local}@${AIRACCOUNT_PLACEHOLDER_EMAIL_DOMAIN}`;
}

function displayName(profile: Record<string, unknown>, wallet: AirAccountWallet, sub: string | null): string {
  const name = stringClaim(profile.name);
  if (name) return name;
  if (wallet.walletAddress) return wallet.walletAddress;
  return sub ? `AirAccount ${sub}` : "AirAccount";
}

function walletFromClaims(claims: Record<string, unknown>): AirAccountWallet {
  const address = claims.wallet_address;
  const chain = claims.chain_id;
  const chainId = typeof chain === "number" && Number.isSafeInteger(chain) ? String(chain) : chain;
  return {
    walletAddress: typeof address === "string" && /^0x[0-9a-fA-F]{40}$/.test(address) ? address : null,
    chainId: typeof chainId === "string" && /^[1-9]\d*$/.test(chainId) ? chainId : null,
  };
}

function stringClaim(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return null;
}

function decodeJwtPayload(idToken: string): Record<string, unknown> | null {
  const payload = idToken.split(".")[1];
  if (!payload) return null;
  try {
    const json = new TextDecoder().decode(fromBase64Url(payload));
    const value: unknown = JSON.parse(json);
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    return value as Record<string, unknown>;
  } catch {
    return null;
  }
}

function fromBase64Url(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
