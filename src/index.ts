import type { GenericEndpointContext } from "@better-auth/core";
import { BASE_ERROR_CODES } from "@better-auth/core/error";
import type { BetterAuthPlugin } from "better-auth";
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
  freshSessionMiddleware,
  sensitiveSessionMiddleware,
  sessionMiddleware,
} from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { generateRandomString } from "better-auth/crypto";
import { getCurrentAdapter, runWithTransaction } from "@better-auth/core/context";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorSelectionCriteria,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import {
  cose,
  decodeAttestationObject,
  decodeClientDataJSON,
  decodeCredentialPublicKey,
  isoBase64URL,
} from "@simplewebauthn/server/helpers";
import { boundedString, nonEmptyString, objectRecord, objectSchema, type Check } from "./validate.js";

export const AIRACCOUNT_ERROR_CODES = {
  SESSION_REQUIRED: {
    code: "SESSION_REQUIRED",
    message: "An authenticated session is required to register an AirAccount passkey",
  },
  CHALLENGE_NOT_FOUND: {
    code: "CHALLENGE_NOT_FOUND",
    message: "The challenge is unknown, expired, or already used",
  },
  CHALLENGE_USER_MISMATCH: {
    code: "CHALLENGE_USER_MISMATCH",
    message: "The challenge belongs to a different user",
  },
  UNEXPECTED_RP_ID: {
    code: "UNEXPECTED_RP_ID",
    message: "The KMS returned registration options for an unexpected rpId",
  },
  REGISTRATION_VERIFICATION_FAILED: {
    code: "REGISTRATION_VERIFICATION_FAILED",
    message: "The registration response failed verification",
  },
  REGISTRATION_PERSIST_FAILED: {
    code: "REGISTRATION_PERSIST_FAILED",
    message: "Persisting the registration failed; nothing was stored",
  },
  KMS_BEGIN_FAILED: {
    code: "KMS_BEGIN_FAILED",
    message: "The KMS failed to start the registration",
  },
  KMS_COMPLETE_FAILED: {
    code: "KMS_COMPLETE_FAILED",
    message: "The KMS failed to complete the registration",
  },
  KMS_CREDENTIAL_MISMATCH: {
    code: "KMS_CREDENTIAL_MISMATCH",
    message: "The KMS returned a different credential id than the one presented",
  },
  AUTHENTICATION_FAILED: {
    code: "AUTHENTICATION_FAILED",
    message: "Authentication failed",
  },
  SESSION_CREATION_FAILED: {
    code: "SESSION_CREATION_FAILED",
    message: "Unable to create a session",
  },
  USER_NOT_FOUND: {
    code: "USER_NOT_FOUND",
    message: "User not found",
  },
  PASSKEY_NOT_FOUND: {
    code: "PASSKEY_NOT_FOUND",
    message: "Passkey not found",
  },
  PASSKEY_DELETE_FAILED: {
    code: "PASSKEY_DELETE_FAILED",
    message: "Deleting the passkey failed",
  },
  PASSKEY_UNLINK_NOT_ALLOWED: {
    code: "PASSKEY_UNLINK_NOT_ALLOWED",
    message: "Delete this passkey with /airaccount/passkeys/delete",
  },
  SESSION_REVOKE_FAILED: {
    code: "SESSION_REVOKE_FAILED",
    message: "The passkey was deleted, but not every other session could be revoked",
  },
} as const;

export interface AirAccountKmsOptions {
  /** KMS base URL. Default https://kms.aastar.io */
  endpoint?: string;
  /** Sent as the `x-api-key` header when configured. */
  apiKey?: string;
  /**
   * Origin sent to the KMS (it derives the rpId from it). Default: options.origins[0].
   * If set, it must be one of options.origins.
   */
  origin?: string;
  /** fetch implementation, mainly for tests. Default: global fetch. */
  fetch?: typeof fetch;
}

export interface AirAccountPasskeyUser {
  id: string;
  email: string;
  name: string;
}

export interface AirAccountPasskeyAddedEvent {
  user: AirAccountPasskeyUser;
  credentialId: string;
  createdAt: Date;
}

export interface AirAccountPasskeyRemovedEvent {
  user: AirAccountPasskeyUser;
  credentialId: string;
  removedAt: Date;
}

export interface AirAccountOptions {
  /**
   * WebAuthn rpId. Default "aastar.io". Production must keep the default:
   * "aastar.io" is the security boundary of every AirAccount passkey.
   * A custom rpId (e.g. "localhost") is only for local development.
   */
  rpId?: string;
  /** Allowed WebAuthn origins. Required, at least one, https (localhost excepted). */
  origins: string[];
  /**
   * Entries of `origins` that are allowed although they are not on the rpId
   * (WebAuthn Related Origin Requests). Exact https origins, no wildcards. The
   * rpId must list them in its /.well-known/webauthn file.
   */
  relatedOrigins?: string[];
  /**
   * Register passkeys for sign-in only: ES256, verified locally, never calls
   * the KMS and stores no KMS key. Cannot be combined with `kms`. Default false.
   */
  loginOnly?: boolean;
  /**
   * Maximum age in seconds of the session that adds or deletes a passkey, on
   * top of Better Auth's own `session.freshAge`. Default: no extra limit.
   */
  registrationFreshAgeSeconds?: number;
  /**
   * Called and awaited after a passkey was stored. A failure is logged and
   * does not fail the request. `ctx.request` is the incoming request.
   */
  onPasskeyAdded?: (event: AirAccountPasskeyAddedEvent, ctx: GenericEndpointContext) => Promise<void>;
  /** Same as `onPasskeyAdded`, after /airaccount/passkeys/delete removed a passkey. */
  onPasskeyRemoved?: (event: AirAccountPasskeyRemovedEvent, ctx: GenericEndpointContext) => Promise<void>;
  kms?: AirAccountKmsOptions;
  /** Challenge time-to-live in seconds. Default 300. */
  challengeTtlSeconds?: number;
}

const DEFAULT_RP_ID = "aastar.io";
const DEFAULT_KMS_ENDPOINT = "https://kms.aastar.io";
const DEFAULT_CHALLENGE_TTL_SECONDS = 300;
// The register challenge identifier embeds the session user id, so a leaked
// challengeId is useless to any other account.
const REGISTER_IDENTIFIER_PREFIX = "airaccount-register:";
const SIGN_IN_IDENTIFIER_PREFIX = "airaccount-sign-in:";
const AIRACCOUNT_PROVIDER_ID = "airaccount";
/** COSE ES256. The KMS wallet only supports P-256, so login-only mode allows nothing else. */
const COSE_ALG_ES256 = -7;
/** Per-string-field cap for WebAuthn response fields (base64url payloads). */
const MAX_FIELD_LENGTH = 16 * 1024;

interface KmsBeginRegistrationResponse {
  ChallengeId: string;
  Options: PublicKeyCredentialCreationOptionsJSON;
}

interface KmsCompleteRegistrationResponse {
  KeyId: string;
  CredentialId: string;
  Status: string;
}

interface StoredRegistrationChallenge {
  type: "airaccount-registration";
  userId: string;
  challenge: string;
  kmsChallengeId: string;
  kmsEndpoint: string;
  userHandle: string;
  supportedAlgorithms: number[];
}

interface StoredLoginOnlyRegistrationChallenge {
  type: "airaccount-login-only-registration";
  userId: string;
  challenge: string;
  userHandle: string;
}

interface StoredSignInChallenge {
  type: "airaccount-sign-in";
  challenge: string;
}

/** Row shape of the plugin's `airAccountPasskey` model. */
export interface AirAccountPasskeyRow {
  id: string;
  userId: string;
  credentialId: string;
  publicKey: string;
  counter: number;
  transports: string | null;
  userHandle: string;
  /** Null for a login-only passkey. */
  kmsEndpoint: string | null;
  /** Null for a login-only passkey: it has no KMS key and no wallet. */
  kmsKeyId: string | null;
  address: string | null;
  chainId: number | null;
  createdAt: Date;
}

const schema = {
  airAccountPasskey: {
    fields: {
      userId: {
        type: "string",
        required: true,
        index: true,
        references: { model: "user", field: "id" },
      },
      credentialId: { type: "string", required: true, unique: true },
      publicKey: { type: "string", required: true },
      counter: { type: "number", required: true },
      transports: { type: "string", required: false },
      userHandle: { type: "string", required: true },
      kmsEndpoint: { type: "string", required: false },
      kmsKeyId: { type: "string", required: false },
      address: { type: "string", required: false },
      chainId: { type: "number", required: false },
      createdAt: { type: "date", required: true },
    },
  },
} as const;

function assertSecureUrl(value: string, label: string): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`airAccount: ${label} is not a valid URL: ${value}`);
  }
  if (url.protocol !== "https:" && url.hostname !== "localhost") {
    throw new Error(`airAccount: ${label} must use https (localhost excepted): ${value}`);
  }
}

function validateOptions(options: AirAccountOptions, rpId: string): string {
  if (!Array.isArray(options.origins) || options.origins.length === 0) {
    throw new Error("airAccount: options.origins must be a non-empty array");
  }
  const relatedOrigins = options.relatedOrigins ?? [];
  if (!Array.isArray(relatedOrigins)) {
    throw new Error("airAccount: options.relatedOrigins must be an array");
  }
  for (const origin of relatedOrigins) {
    let url: URL | undefined;
    try {
      url = new URL(origin);
    } catch {
      // Reported below.
    }
    // new URL() accepts "*" in a host name, so wildcards need their own check.
    if (url?.protocol !== "https:" || url.origin !== origin || origin.includes("*")) {
      throw new Error(`airAccount: options.relatedOrigins entry must be a bare https origin without wildcards: ${origin}`);
    }
    if (!options.origins.includes(origin)) {
      throw new Error(`airAccount: options.relatedOrigins entry must also be in options.origins: ${origin}`);
    }
  }
  const isOnRpId = (hostname: string) => hostname === rpId || hostname.endsWith(`.${rpId}`);
  for (const origin of options.origins) {
    assertSecureUrl(origin, "options.origins entry");
    const url = new URL(origin);
    // An origin with a path or a trailing slash never equals the browser's
    // clientDataJSON origin, so every ceremony would fail. Reject it up front.
    if (url.origin !== origin) {
      throw new Error(`airAccount: options.origins entry must be a bare origin like ${url.origin}: ${origin}`);
    }
    // WebAuthn only lets a page use an rpId that is its own host or a
    // registrable suffix of it, unless the rpId lists the origin as related.
    if (!isOnRpId(url.hostname) && !relatedOrigins.includes(origin)) {
      throw new Error(`airAccount: origin ${origin} is not on rpId ${rpId} or one of its subdomains`);
    }
  }
  const { registrationFreshAgeSeconds } = options;
  if (
    registrationFreshAgeSeconds !== undefined &&
    (!Number.isSafeInteger(registrationFreshAgeSeconds) || registrationFreshAgeSeconds <= 0)
  ) {
    throw new Error("airAccount: options.registrationFreshAgeSeconds must be a positive integer");
  }
  if (options.loginOnly && options.kms !== undefined) {
    throw new Error("airAccount: options.kms cannot be used with options.loginOnly, which never calls the KMS");
  }
  assertSecureUrl(options.kms?.endpoint ?? DEFAULT_KMS_ENDPOINT, "options.kms.endpoint");
  if (options.kms?.origin !== undefined) {
    assertSecureUrl(options.kms.origin, "options.kms.origin");
    if (!options.origins.includes(options.kms.origin)) {
      throw new Error("airAccount: options.kms.origin must be one of options.origins");
    }
  }
  const firstOrigin = options.origins[0];
  if (firstOrigin === undefined) {
    throw new Error("airAccount: options.origins must be a non-empty array");
  }
  // The KMS derives the rpId from the Origin header, so a related origin would
  // give it the wrong one.
  if (!options.loginOnly && options.kms?.origin === undefined && !isOnRpId(new URL(firstOrigin).hostname)) {
    throw new Error(
      `airAccount: options.kms.origin must be set because the default, origins[0] (${firstOrigin}), is not on rpId ${rpId}`,
    );
  }
  return firstOrigin;
}

// No Buffer: the plugin must run on edge runtimes without Node compatibility.
function base64urlEncode(bytes: Uint8Array): string {
  return isoBase64URL.fromBuffer(Uint8Array.from(bytes));
}

function base64urlDecode(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(isoBase64URL.toBuffer(value));
}

function parseStoredChallenge<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function boundedField(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
  if (value.length > MAX_FIELD_LENGTH) {
    throw new Error(`${label} must be at most ${MAX_FIELD_LENGTH} characters`);
  }
  return value;
}

/** Structural validation of a WebAuthn response before any crypto or KMS call. */
function assertCredentialResponseShape(
  response: RegistrationResponseJSON | AuthenticationResponseJSON,
  ceremony: "registration" | "authentication",
): void {
  boundedField(response.id, "response.id");
  if (boundedField(response.rawId, "response.rawId") !== response.id) {
    throw new Error("response.id and response.rawId must be equal");
  }
  if (response.type !== "public-key") {
    throw new Error('response.type must be "public-key"');
  }
  const inner = response.response;
  if (!isRecord(inner)) {
    throw new Error("response.response must be an object");
  }
  boundedField(inner.clientDataJSON, "response.response.clientDataJSON");
  if (ceremony === "registration") {
    boundedField(inner.attestationObject, "response.response.attestationObject");
    // Browsers also send these derived fields on registration. They are
    // optional, never trusted, and only bounded here.
    if (inner.authenticatorData !== undefined) {
      boundedField(inner.authenticatorData, "response.response.authenticatorData");
    }
    if (inner.publicKey !== undefined) {
      boundedField(inner.publicKey, "response.response.publicKey");
    }
    if (inner.publicKeyAlgorithm !== undefined && typeof inner.publicKeyAlgorithm !== "number") {
      throw new Error("response.response.publicKeyAlgorithm must be a number");
    }
  } else {
    boundedField(inner.authenticatorData, "response.response.authenticatorData");
    boundedField(inner.signature, "response.response.signature");
    if (inner.userHandle !== undefined && inner.userHandle !== null) {
      boundedField(inner.userHandle, "response.response.userHandle");
    }
  }
  if (inner.transports !== undefined) {
    if (!Array.isArray(inner.transports) || inner.transports.length > 10) {
      throw new Error("response.response.transports must be an array of at most 10 strings");
    }
    for (const transport of inner.transports) {
      if (typeof transport !== "string" || transport.length === 0 || transport.length > 32) {
        throw new Error("response.response.transports entries must be strings of 1..32 characters");
      }
    }
  }
}

/** Canonical unpadded base64url of a WebAuthn user handle, 1..64 bytes. */
function canonicalUserHandle(value: string): string {
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(value)) {
    throw new Error("user handle is not base64url");
  }
  const bytes = isoBase64URL.toBuffer(value.replace(/=+$/, ""));
  if (bytes.length < 1 || bytes.length > 64) {
    throw new Error("user handle must be 1..64 bytes");
  }
  return isoBase64URL.fromBuffer(Uint8Array.from(bytes));
}

/** clientDataJSON must describe a first-party ceremony; cross-origin embeds are rejected. */
function assertNotCrossOrigin(clientDataJSON: string): void {
  let clientData: Record<string, unknown>;
  try {
    clientData = decodeClientDataJSON(clientDataJSON) as unknown as Record<string, unknown>;
  } catch {
    throw new Error("response.response.clientDataJSON is not valid base64url JSON");
  }
  // Absent or exactly false only; a topOrigin means the ceremony ran inside a
  // frame, which this plugin does not support.
  if ((clientData.crossOrigin !== undefined && clientData.crossOrigin !== false) || "topOrigin" in clientData) {
    throw new Error("cross-origin ceremonies are not allowed");
  }
}

function assertChallengeIsBase64url(challenge: string): void {
  let bytes: Uint8Array;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(challenge)) throw new Error("invalid characters");
    bytes = base64urlDecode(challenge);
  } catch {
    throw new Error("Options.challenge is not valid base64url");
  }
  if (bytes.byteLength < 16) {
    throw new Error("Options.challenge must decode to at least 16 bytes");
  }
}

/** ES256 does not fix the curve in COSE, so check that the key really is P-256. */
function assertP256PublicKey(publicKey: Uint8Array<ArrayBuffer>): void {
  const key = decodeCredentialPublicKey(publicKey);
  if (!cose.isCOSEPublicKeyEC2(key) || key.get(cose.COSEKEYS.crv) !== cose.COSECRV.P256) {
    throw new Error("the credential public key is not on P-256");
  }
}

/** The user's passkeys that are still bound to an airaccount account row. */
async function findBoundPasskeys(ctx: GenericEndpointContext, userId: string): Promise<AirAccountPasskeyRow[]> {
  const rows = await ctx.context.adapter.findMany<AirAccountPasskeyRow>({
    model: "airAccountPasskey",
    where: [{ field: "userId", value: userId }],
  });
  const accounts = await ctx.context.adapter.findMany<{ accountId: string }>({
    model: "account",
    where: [
      { field: "userId", value: userId },
      { field: "providerId", value: AIRACCOUNT_PROVIDER_ID },
    ],
  });
  const boundCredentialIds = new Set(accounts.map((account) => account.accountId));
  return rows.filter((row) => boundCredentialIds.has(row.credentialId));
}

function parseTransports(transports: string | null): AuthenticatorTransportFuture[] | undefined {
  return transports ? (transports.split(",") as AuthenticatorTransportFuture[]) : undefined;
}

/** Only the error name: a message could carry the credential id or challenge. */
function errorName(error: unknown): string {
  return error instanceof Error ? error.name : typeof error;
}

/**
 * Ends every session of the user except `currentToken` and returns whether all
 * deletions went through. One at a time: with secondary storage each deletion
 * rewrites the user's shared session list.
 */
async function revokeOtherSessions(
  ctx: GenericEndpointContext,
  userId: string,
  currentToken: string,
): Promise<boolean> {
  const seen = new Set([currentToken]);
  let ok = true;
  // listSessions returns one page of rows, so repeat until nothing new shows up.
  for (;;) {
    let sessions;
    try {
      sessions = await ctx.context.internalAdapter.listSessions(userId, { onlyActiveSessions: true });
    } catch (error) {
      ctx.context.logger.error(`airAccount: listing sessions to revoke failed (${errorName(error)})`);
      return false;
    }
    const pending = sessions.filter((session) => !seen.has(session.token));
    if (pending.length === 0) return ok;
    for (const { token } of pending) {
      seen.add(token);
      try {
        await ctx.context.internalAdapter.deleteSession(token);
      } catch (error) {
        ok = false;
        ctx.context.logger.error(`airAccount: revoking a session failed (${errorName(error)})`);
      }
    }
  }
}

export function airAccount(options: AirAccountOptions): BetterAuthPlugin {
  const rpId = options.rpId ?? DEFAULT_RP_ID;
  const defaultKmsOrigin = validateOptions(options, rpId);
  const kmsEndpoint = options.kms?.endpoint ?? DEFAULT_KMS_ENDPOINT;
  // Never follow redirects: a 3xx from the KMS must fail the call, not send
  // credentials to the Location target.
  const kmsFetch = options.kms?.fetch ?? globalThis.fetch.bind(globalThis);
  const kmsApiKey = options.kms?.apiKey;
  const kmsOrigin = options.kms?.origin ?? defaultKmsOrigin;
  const challengeTtlSeconds = options.challengeTtlSeconds ?? DEFAULT_CHALLENGE_TTL_SECONDS;

  const loginOnly = options.loginOnly ?? false;
  const { registrationFreshAgeSeconds, onPasskeyAdded, onPasskeyRemoved } = options;

  function assertRecentSession(createdAt: Date): void {
    if (registrationFreshAgeSeconds === undefined) return;
    const age = Date.now() - new Date(createdAt).getTime();
    if (!(age < registrationFreshAgeSeconds * 1000)) {
      throw APIError.from("FORBIDDEN", BASE_ERROR_CODES.SESSION_NOT_FRESH);
    }
  }

  /** The change is already stored, so a failing callback is only logged. */
  async function notify<E>(
    name: string,
    callback: ((event: E, ctx: GenericEndpointContext) => Promise<void>) | undefined,
    event: E,
    ctx: GenericEndpointContext,
  ): Promise<void> {
    if (!callback) return;
    try {
      await callback(event, ctx);
    } catch (error) {
      ctx.context.logger.error(`airAccount: ${name} callback failed (${errorName(error)})`);
    }
  }

  async function kmsPost<T>(path: string, body: unknown): Promise<T> {
    const response = await kmsFetch(`${kmsEndpoint}${path}`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/json",
        ...(kmsApiKey ? { "x-api-key": kmsApiKey } : {}),
        // The KMS derives the rpId from the Origin header; server-side calls
        // must send one explicitly.
        origin: kmsOrigin,
      },
      body: JSON.stringify(body),
    });
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      throw new Error(`KMS ${path} responded with a redirect (status ${response.status})`);
    }
    if (!response.ok) {
      throw new Error(`KMS ${path} responded with status ${response.status}`);
    }
    return (await response.json()) as T;
  }

  const registerOptions = createAuthEndpoint(
    "/airaccount/register/options",
    {
      method: "POST",
      use: [sensitiveSessionMiddleware, freshSessionMiddleware],
    },
    async (ctx) => {
      const user = ctx.context.session.user;
      assertRecentSession(ctx.context.session.session.createdAt);
      if (loginOnly) {
        const bound = await findBoundPasskeys(ctx, user.id);
        const creationOptions = await generateRegistrationOptions({
          rpName: ctx.context.options.appName ?? rpId,
          rpID: rpId,
          // Random per ceremony, so it reveals nothing about the user.
          userID: crypto.getRandomValues(new Uint8Array(32)),
          userName: user.email,
          userDisplayName: user.name || user.email,
          attestationType: "none",
          excludeCredentials: bound.map((row) => ({
            id: row.credentialId,
            transports: parseTransports(row.transports),
          })),
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
          supportedAlgorithmIDs: [COSE_ALG_ES256],
        });
        const challengeId = generateRandomString(32);
        await ctx.context.internalAdapter.createVerificationValue({
          identifier: `${REGISTER_IDENTIFIER_PREFIX}${user.id}:${challengeId}`,
          value: JSON.stringify({
            type: "airaccount-login-only-registration",
            userId: user.id,
            challenge: creationOptions.challenge,
            userHandle: creationOptions.user.id,
          } satisfies StoredLoginOnlyRegistrationChallenge),
          expiresAt: new Date(Date.now() + challengeTtlSeconds * 1000),
        });
        return ctx.json({ challengeId, options: creationOptions });
      }
      let kms: KmsBeginRegistrationResponse;
      try {
        kms = await kmsPost<KmsBeginRegistrationResponse>("/BeginRegistration", {
          UserName: user.email,
          UserDisplayName: user.name,
        });
      } catch {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      if (!isRecord(kms) || typeof kms.ChallengeId !== "string" || kms.ChallengeId.length === 0) {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      const kmsOptions = kms.Options;
      if (!isRecord(kmsOptions) || typeof kmsOptions.challenge !== "string") {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      try {
        assertChallengeIsBase64url(kmsOptions.challenge);
      } catch {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      if ((kmsOptions.rp as { id?: unknown } | undefined)?.id !== rpId) {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.UNEXPECTED_RP_ID);
      }
      const kmsUser = kmsOptions.user as { id?: unknown } | undefined;
      if (!isRecord(kmsUser) || typeof kmsUser.id !== "string") {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      // Browsers return userHandle as unpadded base64url of the bytes; store
      // that canonical form so the sign-in comparison cannot drift.
      let userHandle: string;
      try {
        userHandle = canonicalUserHandle(kmsUser.id);
      } catch {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      if (
        !Array.isArray(kmsOptions.pubKeyCredParams) ||
        kmsOptions.pubKeyCredParams.length === 0 ||
        !kmsOptions.pubKeyCredParams.every(
          (param) => isRecord(param) && typeof param.alg === "number",
        )
      ) {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      // Sign-in is username-less (discoverable credentials), so the passkey
      // must be a resident key; force it no matter what the KMS returned.
      const returnedOptions: PublicKeyCredentialCreationOptionsJSON = {
        ...kmsOptions,
        // Only "none" attestation is verified (see register/verify), so do not
        // ask the browser for anything else.
        attestation: "none",
        authenticatorSelection: {
          ...(kmsOptions.authenticatorSelection as AuthenticatorSelectionCriteria | undefined),
          residentKey: "required",
          requireResidentKey: true,
          userVerification: "required",
        },
      };
      const challengeId = generateRandomString(32);
      await ctx.context.internalAdapter.createVerificationValue({
        identifier: `${REGISTER_IDENTIFIER_PREFIX}${user.id}:${challengeId}`,
        value: JSON.stringify({
          type: "airaccount-registration",
          userId: user.id,
          challenge: kmsOptions.challenge,
          kmsChallengeId: kms.ChallengeId,
          kmsEndpoint,
          userHandle,
          supportedAlgorithms: kmsOptions.pubKeyCredParams.map((param) => (param as { alg: number }).alg),
        } satisfies StoredRegistrationChallenge),
        expiresAt: new Date(Date.now() + challengeTtlSeconds * 1000),
      });
      return ctx.json({ challengeId, options: returnedOptions });
    },
  );

  const registerVerifyBody = objectSchema({
    challengeId: nonEmptyString("challengeId"),
    response: objectRecord("response") as unknown as Check<RegistrationResponseJSON>,
  });

  const registerVerify = createAuthEndpoint(
    "/airaccount/register/verify",
    {
      method: "POST",
      use: [sensitiveSessionMiddleware, freshSessionMiddleware],
      body: registerVerifyBody,
    },
    async (ctx) => {
      const { challengeId, response } = ctx.body;
      const session = ctx.context.session;
      assertRecentSession(session.session.createdAt);
      try {
        assertCredentialResponseShape(response, "registration");
      } catch {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      // Consume first: a challenge is single-use, expired or not. The
      // identifier embeds the session user id, so another user presenting
      // this challengeId consumes nothing of ours.
      const consumed = await ctx.context.internalAdapter.consumeVerificationValue(
        `${REGISTER_IDENTIFIER_PREFIX}${session.user.id}:${challengeId}`,
      );
      if (!consumed) {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.CHALLENGE_NOT_FOUND);
      }
      const stored = parseStoredChallenge<StoredRegistrationChallenge | StoredLoginOnlyRegistrationChallenge>(
        consumed.value,
      );
      if (
        !stored ||
        (stored.type !== "airaccount-registration" && stored.type !== "airaccount-login-only-registration") ||
        stored.userId !== session.user.id
      ) {
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.CHALLENGE_USER_MISMATCH);
      }
      // A challenge only counts in the mode (and for the KMS) that made it.
      const kmsChallenge = stored.type === "airaccount-registration" ? stored : null;
      if (loginOnly ? kmsChallenge !== null : kmsChallenge?.kmsEndpoint !== kmsEndpoint) {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.CHALLENGE_NOT_FOUND);
      }
      try {
        assertNotCrossOrigin(response.response.clientDataJSON);
      } catch {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      // Only "none" attestation is accepted: anything else makes the server
      // fetch certificate chains / metadata from external services.
      try {
        const attestation = decodeAttestationObject(base64urlDecode(response.response.attestationObject));
        if (attestation.get("fmt") !== "none") {
          throw new Error(`attestation fmt ${attestation.get("fmt")} is not allowed`);
        }
      } catch {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      let verification;
      try {
        verification = await verifyRegistrationResponse({
          response,
          expectedChallenge: stored.challenge,
          expectedOrigin: options.origins,
          expectedRPID: rpId,
          requireUserVerification: true,
          supportedAlgorithmIDs: kmsChallenge ? kmsChallenge.supportedAlgorithms : [COSE_ALG_ES256],
        });
      } catch {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      const registrationInfo = verification.registrationInfo;
      if (!verification.verified || !registrationInfo) {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      const credential = registrationInfo.credential;
      if (credential.id !== response.id) {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      if (loginOnly) {
        try {
          assertP256PublicKey(credential.publicKey);
        } catch {
          throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
        }
      }
      const existing = await ctx.context.adapter.findOne({
        model: "airAccountPasskey",
        where: [{ field: "credentialId", value: credential.id }],
      });
      if (existing) {
        // Same error as a verification failure: do not reveal whether the
        // credential is registered.
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      let kmsKeyId: string | null = null;
      if (kmsChallenge) {
        let kmsResult: KmsCompleteRegistrationResponse;
        try {
          kmsResult = await kmsPost<KmsCompleteRegistrationResponse>("/CompleteRegistration", {
            ChallengeId: kmsChallenge.kmsChallengeId,
            // Only the fields a WebAuthn verifier needs, rebuilt explicitly:
            // derived fields such as response.publicKey are dropped so the KMS
            // must take the key from the same attestation verified above.
            Credential: {
              id: response.id,
              rawId: response.rawId,
              type: response.type,
              ...(typeof response.authenticatorAttachment === "string"
                ? { authenticatorAttachment: response.authenticatorAttachment }
                : {}),
              clientExtensionResults: isRecord(response.clientExtensionResults) ? response.clientExtensionResults : {},
              response: {
                clientDataJSON: response.response.clientDataJSON,
                attestationObject: response.response.attestationObject,
                ...(response.response.transports ? { transports: response.response.transports } : {}),
              },
            },
          });
        } catch {
          throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_COMPLETE_FAILED);
        }
        if (
          !isRecord(kmsResult) ||
          typeof kmsResult.KeyId !== "string" ||
          kmsResult.KeyId.length === 0 ||
          typeof kmsResult.CredentialId !== "string" ||
          kmsResult.CredentialId.length === 0 ||
          // Key derivation is asynchronous (the KMS reports "ready" later), so
          // only an explicit failure state is rejected here.
          typeof kmsResult.Status !== "string" ||
          kmsResult.Status.length === 0 ||
          ["error", "failed"].includes(kmsResult.Status.toLowerCase())
        ) {
          throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_COMPLETE_FAILED);
        }
        if (kmsResult.CredentialId !== credential.id) {
          throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_CREDENTIAL_MISMATCH);
        }
        kmsKeyId = kmsResult.KeyId;
      }
      // Write the passkey row and the account row atomically; if either
      // fails, nothing is persisted. The catch also deletes the passkey row
      // for adapters without real transaction support.
      const createdAt = new Date();
      let createdRowId: string | undefined;
      try {
        await runWithTransaction(ctx.context.adapter, async () => {
          const adapter = await getCurrentAdapter(ctx.context.adapter);
          const created = await adapter.create<Record<string, unknown>, { id: string }>({
            model: "airAccountPasskey",
            data: {
              userId: session.user.id,
              credentialId: credential.id,
              publicKey: base64urlEncode(credential.publicKey),
              counter: credential.counter,
              transports: response.response.transports?.join(",") ?? null,
              userHandle: stored.userHandle,
              kmsEndpoint: kmsChallenge?.kmsEndpoint ?? null,
              kmsKeyId,
              address: null,
              chainId: null,
              createdAt,
            },
          });
          createdRowId = created.id;
          const account = await ctx.context.internalAdapter.createAccount({
            userId: session.user.id,
            accountId: credential.id,
            providerId: AIRACCOUNT_PROVIDER_ID,
          });
          if (!account) {
            throw new Error("account creation was rejected");
          }
        });
      } catch {
        // Undo only the row this request created. A concurrent request that
        // registered the same credential keeps its own row.
        if (createdRowId !== undefined) {
          const rowId = createdRowId;
          await ctx.context.adapter
            .deleteMany({ model: "airAccountPasskey", where: [{ field: "id", value: rowId }] })
            .catch(() => {});
        }
        throw APIError.from("INTERNAL_SERVER_ERROR", AIRACCOUNT_ERROR_CODES.REGISTRATION_PERSIST_FAILED);
      }
      const { id, email, name } = session.user;
      await notify(
        "onPasskeyAdded",
        onPasskeyAdded,
        { user: { id, email, name }, credentialId: credential.id, createdAt },
        ctx,
      );
      return ctx.json({ credentialId: credential.id, kmsKeyId });
    },
  );

  const signInOptions = createAuthEndpoint(
    "/airaccount/sign-in/options",
    { method: "POST" },
    async (ctx) => {
      const authenticationOptions = await generateAuthenticationOptions({
        rpID: rpId,
        userVerification: "required",
        // Empty on purpose: discoverable credentials, the user is identified
        // by the credential id in the assertion.
        allowCredentials: [],
      });
      const challengeId = generateRandomString(32);
      await ctx.context.internalAdapter.createVerificationValue({
        identifier: `${SIGN_IN_IDENTIFIER_PREFIX}${challengeId}`,
        value: JSON.stringify({
          type: "airaccount-sign-in",
          challenge: authenticationOptions.challenge,
        } satisfies StoredSignInChallenge),
        expiresAt: new Date(Date.now() + challengeTtlSeconds * 1000),
      });
      return ctx.json({ challengeId, options: authenticationOptions });
    },
  );

  const signInVerifyBody = objectSchema({
    challengeId: nonEmptyString("challengeId"),
    response: objectRecord("response") as unknown as Check<AuthenticationResponseJSON>,
  });

  const signInVerify = createAuthEndpoint(
    "/airaccount/sign-in/verify",
    {
      method: "POST",
      body: signInVerifyBody,
    },
    async (ctx) => {
      const { challengeId, response } = ctx.body;
      const fail = () => APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.AUTHENTICATION_FAILED);
      try {
        assertCredentialResponseShape(response, "authentication");
      } catch {
        throw fail();
      }
      // Consume first: a challenge is single-use, expired or not.
      const consumed = await ctx.context.internalAdapter.consumeVerificationValue(
        `${SIGN_IN_IDENTIFIER_PREFIX}${challengeId}`,
      );
      if (!consumed) {
        throw fail();
      }
      const stored = parseStoredChallenge<StoredSignInChallenge>(consumed.value);
      if (!stored || stored.type !== "airaccount-sign-in") {
        throw fail();
      }
      const passkey = await ctx.context.adapter.findOne<AirAccountPasskeyRow>({
        model: "airAccountPasskey",
        where: [{ field: "credentialId", value: response.id }],
      });
      // Same error whether the credential is unknown or verification fails.
      if (!passkey) {
        throw fail();
      }
      // The passkey must still be bound to an airaccount account row;
      // unlinking the account removes the passkey and must end sign-in.
      const account = await ctx.context.adapter.findOne<{ userId: string }>({
        model: "account",
        where: [
          { field: "providerId", value: AIRACCOUNT_PROVIDER_ID },
          { field: "accountId", value: passkey.credentialId },
        ],
      });
      if (!account || account.userId !== passkey.userId) {
        throw fail();
      }
      const presentedUserHandle = (response.response as { userHandle?: unknown }).userHandle;
      if (typeof presentedUserHandle !== "string" || presentedUserHandle !== passkey.userHandle) {
        throw fail();
      }
      try {
        assertNotCrossOrigin(response.response.clientDataJSON);
      } catch {
        throw fail();
      }
      let verification;
      try {
        verification = await verifyAuthenticationResponse({
          response,
          expectedChallenge: stored.challenge,
          expectedOrigin: options.origins,
          expectedRPID: rpId,
          credential: {
            id: passkey.credentialId,
            publicKey: base64urlDecode(passkey.publicKey),
            counter: passkey.counter,
            transports: parseTransports(passkey.transports),
          },
          requireUserVerification: true,
        });
      } catch {
        throw fail();
      }
      if (!verification.verified) {
        throw fail();
      }
      // Conditional update: only advance the counter if the row still holds
      // the value we verified against. A concurrent assertion with the same
      // counter then updates nothing and is rejected.
      const updated = await ctx.context.adapter.update({
        model: "airAccountPasskey",
        where: [
          { field: "id", value: passkey.id },
          { field: "counter", value: passkey.counter },
        ],
        update: { counter: verification.authenticationInfo.newCounter },
      });
      if (!updated) {
        throw fail();
      }
      const createdSession = await ctx.context.internalAdapter.createSession(passkey.userId);
      if (!createdSession) {
        throw APIError.from("INTERNAL_SERVER_ERROR", AIRACCOUNT_ERROR_CODES.SESSION_CREATION_FAILED);
      }
      // The passkey may have been deleted since it was looked up, after the
      // deletion already listed the sessions to revoke.
      const stillBound = await ctx.context.adapter.findOne<{ id: string }>({
        model: "account",
        where: [
          { field: "providerId", value: AIRACCOUNT_PROVIDER_ID },
          { field: "accountId", value: passkey.credentialId },
          { field: "userId", value: passkey.userId },
        ],
      });
      if (!stillBound) {
        await ctx.context.internalAdapter.deleteSession(createdSession.token);
        throw fail();
      }
      const user = await ctx.context.internalAdapter.findUserById(passkey.userId);
      if (!user) {
        throw APIError.from("INTERNAL_SERVER_ERROR", AIRACCOUNT_ERROR_CODES.USER_NOT_FOUND);
      }
      await setSessionCookie(ctx, { session: createdSession, user });
      return ctx.json({ user: { id: user.id, email: user.email, name: user.name } });
    },
  );

  const status = createAuthEndpoint(
    "/airaccount/status",
    {
      method: "GET",
      use: [sessionMiddleware],
    },
    async (ctx) => {
      // Only passkeys still bound to an airaccount account row are listed.
      const passkeys = await findBoundPasskeys(ctx, ctx.context.session.user.id);
      return ctx.json({
        passkeys: passkeys.map((row) => ({
          credentialId: row.credentialId,
          kmsEndpoint: row.kmsEndpoint,
          kmsKeyId: row.kmsKeyId,
          address: row.address,
          chainId: row.chainId,
          createdAt: row.createdAt,
        })),
      });
    },
  );

  const deletePasskey = createAuthEndpoint(
    "/airaccount/passkeys/delete",
    {
      method: "POST",
      use: [sensitiveSessionMiddleware, freshSessionMiddleware],
      body: objectSchema({ credentialId: boundedString("credentialId", MAX_FIELD_LENGTH) }),
    },
    async (ctx) => {
      const { credentialId } = ctx.body;
      const session = ctx.context.session;
      assertRecentSession(session.session.createdAt);
      const passkey = await ctx.context.adapter.findOne<AirAccountPasskeyRow>({
        model: "airAccountPasskey",
        where: [
          { field: "credentialId", value: credentialId },
          { field: "userId", value: session.user.id },
        ],
      });
      // Same error whether the passkey is unknown or belongs to someone else.
      if (!passkey) {
        throw APIError.from("NOT_FOUND", AIRACCOUNT_ERROR_CODES.PASSKEY_NOT_FOUND);
      }
      const accountWhere = [
        { field: "providerId", value: AIRACCOUNT_PROVIDER_ID },
        { field: "accountId", value: passkey.credentialId },
        { field: "userId", value: session.user.id },
      ];
      try {
        await runWithTransaction(
          ctx.context.adapter,
          async () => {
            const adapter = await getCurrentAdapter(ctx.context.adapter);
            // The account row goes first: without real transactions a failure
            // in between leaves a passkey that cannot sign in and can be
            // deleted again.
            const account = await adapter.findOne<{ id: string }>({ model: "account", where: accountWhere });
            if (account) {
              await ctx.context.internalAdapter.deleteAccount(account.id);
              // A host database hook can veto the delete without an error.
              if (await adapter.findOne({ model: "account", where: accountWhere })) {
                throw new Error("account deletion was rejected");
              }
            }
            await adapter.deleteMany({
              model: "airAccountPasskey",
              where: [{ field: "id", value: passkey.id }],
            });
          },
          {
            // The rows are gone by then, so the sessions must still be revoked.
            onAfterCommitHookError: (error) => {
              ctx.context.logger.error(`airAccount: a hook failed after deleting a passkey (${errorName(error)})`);
            },
          },
        );
      } catch {
        throw APIError.from("INTERNAL_SERVER_ERROR", AIRACCOUNT_ERROR_CODES.PASSKEY_DELETE_FAILED);
      }
      const removedAt = new Date();
      const revoked = await revokeOtherSessions(ctx, session.user.id, session.session.token);
      const { id, email, name } = session.user;
      await notify(
        "onPasskeyRemoved",
        onPasskeyRemoved,
        { user: { id, email, name }, credentialId: passkey.credentialId, removedAt },
        ctx,
      );
      if (!revoked) {
        throw APIError.from("INTERNAL_SERVER_ERROR", AIRACCOUNT_ERROR_CODES.SESSION_REVOKE_FAILED);
      }
      return ctx.json({ status: true });
    },
  );

  return {
    id: "airaccount",
    schema,
    rateLimit: [
      {
        pathMatcher: (path: string) =>
          path.startsWith("/airaccount/sign-in/") || path.startsWith("/airaccount/register/") ||
          path === "/airaccount/passkeys/delete",
        window: 60,
        max: 10,
      },
    ],
    endpoints: {
      registerOptions,
      registerVerify,
      signInOptions,
      signInVerify,
      status,
      deletePasskey,
    },
    hooks: {
      before: [
        {
          matcher: (ctx) => ctx.path === "/unlink-account",
          handler: createAuthMiddleware(async (ctx) => {
            const accountId = (ctx.body as { accountId?: unknown } | undefined)?.accountId;
            if (typeof accountId !== "string" || accountId.length === 0) return;
            const account = await ctx.context.adapter.findOne<{ providerId: string; accountId: string; userId: string }>({
              model: "account",
              where: [{ field: "id", value: accountId }],
            });
            if (account?.providerId === AIRACCOUNT_PROVIDER_ID) {
              // Unlinking would skip the recent-session rule, the session
              // revocation and the callback of /airaccount/passkeys/delete.
              if (loginOnly) {
                throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.PASSKEY_UNLINK_NOT_ALLOWED);
              }
              // The account row is gone by the time the after hook runs, so
              // capture what we need now.
              (ctx.context as unknown as Record<string, unknown>).__airAccountUnlink = {
                accountRowId: accountId,
                credentialId: account.accountId,
                userId: account.userId,
              };
            }
          }),
        },
      ],
      after: [
        {
          matcher: (ctx) => ctx.path === "/unlink-account",
          handler: createAuthMiddleware(async (ctx) => {
            if (ctx.context.returned instanceof APIError) return;
            const pending = (ctx.context as unknown as Record<string, unknown>)
              .__airAccountUnlink as { accountRowId: string; credentialId: string; userId: string } | undefined;
            if (!pending) return;
            // A host database hook can veto the delete while the endpoint
            // still reports success. Only clean up if the row is really gone.
            const stillThere = await ctx.context.adapter.findOne({
              model: "account",
              where: [{ field: "id", value: pending.accountRowId }],
            });
            if (stillThere) return;
            await ctx.context.adapter.deleteMany({
              model: "airAccountPasskey",
              where: [
                { field: "credentialId", value: pending.credentialId },
                { field: "userId", value: pending.userId },
              ],
            });
          }),
        },
      ],
    },
    $ERROR_CODES: AIRACCOUNT_ERROR_CODES,
  };
}

export const WALLET_SCOPE = "wallet";

type WhereValue = string | number | boolean | string[] | number[] | Date | null;

interface WalletClaimsContextLike {
  adapter: {
    findMany: <T>(args: {
      model: string;
      where?: { field: string; value: WhereValue }[];
    }) => Promise<T[]>;
  };
}

/**
 * Claims helper for @better-auth/oauth-provider's `customIdTokenClaims` /
 * `customUserInfoClaims`. Only returns claims when the granted scopes contain
 * "wallet", and only from the user's first AirAccount passkey that has an
 * on-chain address (phase 1 never sets one; phase 2 will).
 */
export function airAccountWalletClaims(getAuth: () => { $context: Promise<WalletClaimsContextLike> }) {
  return async (info: { user: { id: string }; scopes: string[] }): Promise<Record<string, unknown>> => {
    if (!info.scopes.includes(WALLET_SCOPE)) return {};
    const context = await getAuth().$context;
    const rows = await context.adapter.findMany<AirAccountPasskeyRow>({
      model: "airAccountPasskey",
      where: [{ field: "userId", value: info.user.id }],
    });
    const bound = await context.adapter.findMany<{ accountId: string }>({
      model: "account",
      where: [
        { field: "userId", value: info.user.id },
        { field: "providerId", value: AIRACCOUNT_PROVIDER_ID },
      ],
    });
    const boundIds = new Set(bound.map((account) => account.accountId));
    const row = rows.find(
      (candidate) =>
        boundIds.has(candidate.credentialId) && typeof candidate.address === "string" && candidate.address.length > 0,
    );
    if (!row || row.address === null) return {};
    return { wallet_address: row.address, chain_id: row.chainId };
  };
}
