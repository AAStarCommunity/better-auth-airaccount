import type { BetterAuthPlugin } from "better-auth";
import {
  APIError,
  createAuthEndpoint,
  freshSessionMiddleware,
  sensitiveSessionMiddleware,
  sessionMiddleware,
} from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { generateRandomString } from "better-auth/crypto";
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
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
  CREDENTIAL_ALREADY_REGISTERED: {
    code: "CREDENTIAL_ALREADY_REGISTERED",
    message: "This credential is already registered",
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
  /** Origin sent to the KMS (it derives the rpId from it). Default: options.origins[0]. */
  origin?: string;
  /** fetch implementation, mainly for tests. Default: global fetch. */
  fetch?: typeof fetch;
}

export interface AirAccountOptions {
  /** WebAuthn rpId. Default "aastar.io". */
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
const REGISTER_IDENTIFIER_PREFIX = "airaccount-register:";
const SIGN_IN_IDENTIFIER_PREFIX = "airaccount-sign-in:";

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

export function airAccount(options: AirAccountOptions): BetterAuthPlugin {
  const rpId = options.rpId ?? DEFAULT_RP_ID;
  const defaultKmsOrigin = validateOptions(options, rpId);
  const kmsEndpoint = options.kms?.endpoint ?? DEFAULT_KMS_ENDPOINT;
  const kmsFetch = options.kms?.fetch ?? globalThis.fetch.bind(globalThis);
  const kmsApiKey = options.kms?.apiKey;
  const kmsOrigin = options.kms?.origin ?? defaultKmsOrigin;
  const challengeTtlSeconds = options.challengeTtlSeconds ?? DEFAULT_CHALLENGE_TTL_SECONDS;

  async function kmsPost<T>(path: string, body: unknown): Promise<T> {
    const response = await kmsFetch(`${kmsEndpoint}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(kmsApiKey ? { "x-api-key": kmsApiKey } : {}),
        // The KMS derives the rpId from the Origin header; server-side calls
        // must send one explicitly.
        origin: kmsOrigin,
      },
      body: JSON.stringify(body),
    });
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
      if (
        typeof kms?.ChallengeId !== "string" ||
        kms.ChallengeId.length === 0 ||
        typeof kms.Options?.challenge !== "string" ||
        kms.Options.challenge.length === 0
      ) {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_BEGIN_FAILED);
      }
      if (kms.Options.rp?.id !== rpId) {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.UNEXPECTED_RP_ID);
      }
      const challengeId = generateRandomString(32);
      await ctx.context.internalAdapter.createVerificationValue({
        identifier: `${REGISTER_IDENTIFIER_PREFIX}${challengeId}`,
        value: JSON.stringify({
          type: "airaccount-registration",
          userId: user.id,
          challenge: kms.Options.challenge,
          kmsChallengeId: kms.ChallengeId,
          kmsEndpoint,
        } satisfies StoredRegistrationChallenge),
        expiresAt: new Date(Date.now() + challengeTtlSeconds * 1000),
      });
      return ctx.json({ challengeId, options: kms.Options });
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
      // Consume first: a challenge is single-use, expired or not.
      const consumed = await ctx.context.internalAdapter.consumeVerificationValue(
        `${REGISTER_IDENTIFIER_PREFIX}${challengeId}`,
      );
      if (!consumed) {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.CHALLENGE_NOT_FOUND);
      }
      const stored = parseStoredChallenge<StoredRegistrationChallenge>(consumed.value);
      if (!stored || stored.type !== "airaccount-registration" || stored.userId !== session.user.id) {
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.CHALLENGE_USER_MISMATCH);
      }
      let verification;
      try {
        verification = await verifyRegistrationResponse({
          response,
          expectedChallenge: stored.challenge,
          expectedOrigin: options.origins,
          expectedRPID: rpId,
          requireUserVerification: true,
        });
      } catch {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      const registrationInfo = verification.registrationInfo;
      if (!verification.verified || !registrationInfo) {
        throw APIError.from("BAD_REQUEST", AIRACCOUNT_ERROR_CODES.REGISTRATION_VERIFICATION_FAILED);
      }
      const credential = registrationInfo.credential;
      const existing = await ctx.context.adapter.findOne({
        model: "airAccountPasskey",
        where: [{ field: "credentialId", value: credential.id }],
      });
      if (existing) {
        throw APIError.from("CONFLICT", AIRACCOUNT_ERROR_CODES.CREDENTIAL_ALREADY_REGISTERED);
      }
      let kmsResult: KmsCompleteRegistrationResponse;
      try {
        kmsResult = await kmsPost<KmsCompleteRegistrationResponse>("/CompleteRegistration", {
          ChallengeId: stored.kmsChallengeId,
          Credential: response,
        });
      } catch {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_COMPLETE_FAILED);
      }
      if (kmsResult.CredentialId !== credential.id) {
        throw APIError.from("BAD_GATEWAY", AIRACCOUNT_ERROR_CODES.KMS_CREDENTIAL_MISMATCH);
      }
      await ctx.context.adapter.create({
        model: "airAccountPasskey",
        data: {
          userId: session.user.id,
          credentialId: credential.id,
          publicKey: base64urlEncode(credential.publicKey),
          counter: credential.counter,
          transports: response.response.transports?.join(",") ?? null,
          kmsEndpoint: stored.kmsEndpoint,
          kmsKeyId: kmsResult.KeyId,
          address: null,
          chainId: null,
          createdAt: new Date(),
        },
      });
      await ctx.context.internalAdapter.createAccount({
        userId: session.user.id,
        accountId: credential.id,
        providerId: "airaccount",
      });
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
      // Consume first: a challenge is single-use, expired or not.
      const consumed = await ctx.context.internalAdapter.consumeVerificationValue(
        `${SIGN_IN_IDENTIFIER_PREFIX}${challengeId}`,
      );
      if (!consumed) {
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.AUTHENTICATION_FAILED);
      }
      const stored = parseStoredChallenge<StoredSignInChallenge>(consumed.value);
      if (!stored || stored.type !== "airaccount-sign-in") {
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.AUTHENTICATION_FAILED);
      }
      const passkey = await ctx.context.adapter.findOne<AirAccountPasskeyRow>({
        model: "airAccountPasskey",
        where: [{ field: "credentialId", value: response.id }],
      });
      // Same error whether the credential is unknown or verification fails.
      if (!passkey) {
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.AUTHENTICATION_FAILED);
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
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.AUTHENTICATION_FAILED);
      }
      if (!verification.verified) {
        throw APIError.from("UNAUTHORIZED", AIRACCOUNT_ERROR_CODES.AUTHENTICATION_FAILED);
      }
      await ctx.context.adapter.update({
        model: "airAccountPasskey",
        where: [{ field: "id", value: passkey.id }],
        update: { counter: verification.authenticationInfo.newCounter },
      });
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
      const rows = await ctx.context.adapter.findMany<AirAccountPasskeyRow>({
        model: "airAccountPasskey",
        where: [{ field: "userId", value: ctx.context.session.user.id }],
      });
      return ctx.json({
        passkeys: rows.map((row) => ({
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
    const row = rows.find((candidate) => typeof candidate.address === "string" && candidate.address.length > 0);
    if (!row || row.address === null) return {};
    return { wallet_address: row.address, chain_id: row.chainId };
  };
}
