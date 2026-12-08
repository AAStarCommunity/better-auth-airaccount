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
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorSelectionCriteria,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { decodeAttestationObject, decodeClientDataJSON, isoBase64URL } from "@simplewebauthn/server/helpers";
import { nonEmptyString, objectRecord, objectSchema, type Check } from "./validate.js";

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

export interface AirAccountOptions {
  /**
   * WebAuthn rpId. Default "aastar.io". Production must keep the default:
   * "aastar.io" is the security boundary of every AirAccount passkey.
   * A custom rpId (e.g. "localhost") is only for local development.
   */
  rpId?: string;
  /** Allowed WebAuthn origins. Required, at least one, https (localhost excepted). */
  origins: string[];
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
  kmsEndpoint: string;
  kmsKeyId: string;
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
      kmsEndpoint: { type: "string", required: true },
      kmsKeyId: { type: "string", required: true },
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
  for (const origin of options.origins) {
    assertSecureUrl(origin, "options.origins entry");
    const url = new URL(origin);
    // An origin with a path or a trailing slash never equals the browser's
    // clientDataJSON origin, so every ceremony would fail. Reject it up front.
    if (url.origin !== origin) {
      throw new Error(`airAccount: options.origins entry must be a bare origin like ${url.origin}: ${origin}`);
    }
    // WebAuthn only lets a page use an rpId that is its own host or a
    // registrable suffix of it.
    if (url.hostname !== rpId && !url.hostname.endsWith(`.${rpId}`)) {
      throw new Error(`airAccount: origin ${origin} is not on rpId ${rpId} or one of its subdomains`);
    }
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
      const stored = parseStoredChallenge<StoredRegistrationChallenge>(consumed.value);
      if (!stored || stored.type !== "airaccount-registration" || stored.userId !== session.user.id) {
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.CHALLENGE_USER_MISMATCH);
      }
      if (stored.kmsEndpoint !== kmsEndpoint) {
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
          supportedAlgorithmIDs: stored.supportedAlgorithms,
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
      const existing = await ctx.context.adapter.findOne({
        model: "airAccountPasskey",
        where: [{ field: "credentialId", value: credential.id }],
      });
      if (existing) {
        // Same error as a verification failure: do not reveal whether the
        // credential is registered.
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      let kmsResult: KmsCompleteRegistrationResponse;
      try {
        kmsResult = await kmsPost<KmsCompleteRegistrationResponse>("/CompleteRegistration", {
          ChallengeId: stored.kmsChallengeId,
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
      // Write the passkey row and the account row atomically; if either
      // fails, nothing is persisted. The catch also deletes the passkey row
      // for adapters without real transaction support.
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
              kmsEndpoint: stored.kmsEndpoint,
              kmsKeyId: kmsResult.KeyId,
              address: null,
              chainId: null,
              createdAt: new Date(),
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
      return ctx.json({ credentialId: credential.id, kmsKeyId: kmsResult.KeyId });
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
            transports: passkey.transports
              ? (passkey.transports.split(",") as AuthenticatorTransportFuture[])
              : undefined,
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
      const userId = ctx.context.session.user.id;
      const rows = await ctx.context.adapter.findMany<AirAccountPasskeyRow>({
        model: "airAccountPasskey",
        where: [{ field: "userId", value: userId }],
      });
      // Only passkeys still bound to an airaccount account row are listed.
      const accounts = await ctx.context.adapter.findMany<{ accountId: string }>({
        model: "account",
        where: [
          { field: "userId", value: userId },
          { field: "providerId", value: AIRACCOUNT_PROVIDER_ID },
        ],
      });
      const boundCredentialIds = new Set(accounts.map((account) => account.accountId));
      return ctx.json({
        passkeys: rows
          .filter((row) => boundCredentialIds.has(row.credentialId))
          .map((row) => ({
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

  return {
    id: "airaccount",
    schema,
    rateLimit: [
      {
        pathMatcher: (path: string) =>
          path.startsWith("/airaccount/sign-in/") || path.startsWith("/airaccount/register/"),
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
