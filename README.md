# @aastar/better-auth-airaccount

A [Better Auth](https://better-auth.com) plugin that lets users **sign in with an AirAccount**: a passkey whose WebAuthn `rpId` is fixed to `aastar.io` and whose on-chain private key is generated and held inside a KMS TEE (trusted execution environment).

The plugin is designed to run inside an identity provider — AAStar's Passport (`https://cos72.aastar.io/passport`, Cloudflare Workers + D1) — so that downstream apps can offer "Sign in with AirAccount" over OIDC.

## Security model

- **Sign-in never touches the KMS and never produces an on-chain signature.** At registration the plugin verifies the WebAuthn registration response itself and stores the passkey *public key* in its own table. At sign-in it verifies the assertion locally against that stored public key. The KMS is only called during registration (`BeginRegistration` / `CompleteRegistration`), where it generates the on-chain key inside the TEE and binds it to the credential.
- The passkey public key lives at the identity provider; the on-chain private key lives in the KMS TEE. Neither side can sign alone.
- Passkeys cannot create users (Passport rule): registering an AirAccount passkey requires an existing, fresh session (email OTP / Google / GitHub first).
- Challenges are single-use (consumed on first verify), expire (`challengeTtlSeconds`, default 300 s), and registration challenges are bound to the session user (`airaccount-register:<userId>:<challengeId>`), so a leaked challenge id is useless to any other account.
- Only `fmt: "none"` attestation is accepted at registration; any other attestation format is rejected before verification so the server never makes outbound requests to certificate/metadata services.
- Cross-origin WebAuthn ceremonies are rejected for both registration and sign-in: `crossOrigin` must be absent or exactly `false`, and a `topOrigin` is never accepted. Passport pages must not be framed.
- The options returned to the browser always force `authenticatorSelection.residentKey = "required"`, `requireResidentKey = true`, `userVerification = "required"`, regardless of what the KMS returned — sign-in is username-less and needs discoverable (resident) credentials.
- The plugin never follows KMS redirects: any 3xx response fails the KMS call instead of sending credentials to the `Location` target.
- Sign-in requires a matching `account` row (`providerId: "airaccount"`, `accountId = credentialId`, same `userId`) in addition to the passkey row. Unlinking that account through the public `/unlink-account` endpoint deletes the passkey row too (via a plugin hook), so the passkey can no longer sign in; `/airaccount/status` only lists passkeys that still have an account binding.
- The signature counter is advanced with a conditional update (`WHERE id = … AND counter = <old value>`); if it no longer matches (a concurrent assertion already advanced it), sign-in fails with 401 and no session is created.
- The registration `userHandle` (the KMS `Options.user.id`, 1–64 bytes, stored in canonical unpadded base64url) is kept on the passkey row and must match the `userHandle` of every sign-in assertion.
- The credential forwarded to `CompleteRegistration` is rebuilt from the verified fields (`id`, `rawId`, `type`, `clientDataJSON`, `attestationObject`, `transports`); derived browser fields such as `response.publicKey` are dropped, so the KMS has to take the key from the same attestation the plugin verified. A `Status` of `error`/`failed`, or none at all, is treated as a failed registration.
- Sign-in errors do not distinguish "unknown credential" from "verification failed" from "unlinked" (all 401 `AUTHENTICATION_FAILED`), duplicate credential ids return the same 400 `REGISTRATION_VERIFICATION_FAILED` as a failed verification, and responses never include the stored public key.

## Installation

```sh
pnpm add @aastar/better-auth-airaccount better-auth
```

## Server setup

```ts
import { betterAuth } from "better-auth";
import { airAccount, airAccountWalletClaims } from "@aastar/better-auth-airaccount";

export const auth = betterAuth({
  baseURL: "https://cos72.aastar.io",
  basePath: "/passport/api/auth",
  secret: process.env.BETTER_AUTH_SECRET,
  plugins: [
    airAccount({
      // rpId defaults to "aastar.io"
      origins: ["https://cos72.aastar.io"],
      kms: {
        // endpoint defaults to "https://kms.aastar.io"
        endpoint: "https://kms.aastar.io",
        apiKey: process.env.KMS_API_KEY,
        // Origin sent to the KMS (it derives the rpId from it).
        // Defaults to origins[0].
        origin: "https://cos72.aastar.io",
      },
      challengeTtlSeconds: 300,
    }),
    // optional: expose the on-chain address as OIDC claims when the
    // "wallet" scope is granted
    oauthProvider({
      customIdTokenClaims: airAccountWalletClaims(() => auth),
      customUserInfoClaims: airAccountWalletClaims(() => auth),
      // ...
    }),
  ],
});
```

`origins` must be non-empty and every entry must be `https` (`localhost` excepted); `kms.endpoint` must be `https` (`localhost` excepted). If `kms.origin` is set it must be one of `origins`. Invalid options throw at startup.

`rpId` defaults to `"aastar.io"` and **production deployments must keep that default** — the rpId is the security boundary of every AirAccount passkey. Overriding it (e.g. `"localhost"`) is only for local development.

### Wallet claims

`airAccountWalletClaims(getAuth)` returns a claims function compatible with `@better-auth/oauth-provider`'s `customIdTokenClaims` / `customUserInfoClaims`. It returns `{}` unless the granted scopes contain `"wallet"` (`WALLET_SCOPE`), in which case it returns `{ wallet_address, chain_id }` from the user's first AirAccount passkey that has an on-chain address. In phase 1 `address` is always empty, so the claims are empty until phase 2 fills it in.

## Client usage

```ts
import { createAuthClient } from "better-auth/client";
import { airAccountClient } from "@aastar/better-auth-airaccount/client";

export const authClient = createAuthClient({
  baseURL: "https://cos72.aastar.io/passport/api/auth",
  plugins: [airAccountClient()],
});

// Requires an existing session (e.g. after email OTP / social sign-in):
await authClient.registerAirAccount();

// No session needed; creates one on success:
await authClient.signInWithAirAccount();
```

## Endpoints

| Method | Path | Session | Description |
| --- | --- | --- | --- |
| POST | `/airaccount/register/options` | required (fresh) | Calls KMS `BeginRegistration`, returns `{ challengeId, options }` |
| POST | `/airaccount/register/verify` | required (fresh) | Verifies the registration locally, calls KMS `CompleteRegistration`, stores the passkey |
| POST | `/airaccount/sign-in/options` | no | Returns discoverable-credential authentication options `{ challengeId, options }` |
| POST | `/airaccount/sign-in/verify` | no | Verifies the assertion locally, creates a session + `set-cookie` |
| GET | `/airaccount/status` | required | Lists the current user's passkeys (no public key / counter) |

`/airaccount/register/*` and `/airaccount/sign-in/*` are rate-limited to 10 requests per 60 seconds by default. Error codes are exported as `AIRACCOUNT_ERROR_CODES`.

### Rate limiting in production

The built-in rule counts per Better Auth instance. On serverless/Workers (one instance per isolate) each instance counts separately, so configure a **shared** rate-limit store and make sure the real client IP reaches Better Auth:

```ts
export const auth = betterAuth({
  // ...
  rateLimit: {
    storage: "database", // or a secondary storage (Redis, KV, …)
  },
  advanced: {
    ipAddress: {
      // behind Cloudflare, trust the CDN header instead of the socket address
      ipAddressHeaders: ["cf-connecting-ip"],
    },
  },
});
```

## Database

The plugin adds one model, `airAccountPasskey`:

| Field | Type | Notes |
| --- | --- | --- |
| `userId` | string | references `user.id`, indexed |
| `credentialId` | string | unique, the WebAuthn credential id |
| `publicKey` | string | base64url-encoded COSE public key |
| `counter` | number | WebAuthn signature counter |
| `transports` | string \| null | comma-separated |
| `userHandle` | string | the KMS `Options.user.id` at registration; must be echoed in every sign-in assertion |
| `kmsEndpoint` | string | KMS base URL used at registration |
| `kmsKeyId` | string | `KeyId` returned by KMS `CompleteRegistration` |
| `address` | string \| null | on-chain address (empty in phase 1) |
| `chainId` | number \| null | on-chain chain id (empty in phase 1) |
| `createdAt` | date | |

A successful registration also creates an `account` row with `providerId: "airaccount"` and `accountId = credentialId`. The passkey row and the account row are written in one transaction (`runWithTransaction` from `@better-auth/core/context`); if either write fails, nothing is persisted and the endpoint returns 500 `REGISTRATION_PERSIST_FAILED` (adapters without real transaction support additionally delete the just-written passkey row in the error path). If the KMS already issued a key at that point, that key is orphaned — see Known limitations.

## Why the rpId must be under `aastar.io`

The WebAuthn `rpId` is the security boundary of a passkey: any origin under the rpId (e.g. `https://cos72.aastar.io` for rpId `aastar.io`) can invoke ceremonies for it, and no other site can. Fixing the rpId to `aastar.io` means every AAStar service shares one credential namespace while unrelated domains are cryptographically excluded. Other domains that want AirAccount sign-in should federate through Passport over OIDC rather than minting their own rpId.

## Phase 2 (not implemented yet)

Creating the on-chain smart account (passkey-at-birth) and 2-of-3 guardian recovery are planned for phase 2. Both need a relayer to submit transactions, because the identity provider must never hold an on-chain private key. Until then `address` and `chainId` stay empty.

## Known limitations

- If the KMS completes a registration but the transactional write of the passkey + account rows then fails (500 `REGISTRATION_PERSIST_FAILED`), the KMS keeps a key that no row points to. Nothing can sign with it without that passkey, but the key cannot be recycled and is not cleaned up.
- On Cloudflare D1 the Better Auth Kysely adapter has no interactive transactions, so the two registration writes are not atomic there. If the Worker stops between them, a passkey row without an account binding remains: it cannot sign in (sign-in and wallet claims require the binding), but it blocks registering the same credential again until it is removed.
- KMS key derivation is asynchronous (`Status` becomes `ready` later). Phase 1 only stores the key id; anything that signs with the key (phase 2) must wait for `ready` first.
- The table layout is not stable before 1.0. There is no migration path between 0.x versions; this package has not been deployed anywhere yet.
- Passkeys registered before this plugin (for example by YetAnotherAA) are not known to it: their public keys live only in the KMS. They need to be registered again, or imported once the KMS exposes a read-only public-key lookup.

## 本地演示

`demo/` 目录是一个本地浏览器演示：Vite dev server（端口 5199）把 `/api/auth/*` 转发给一个内存数据库 + 假 KMS 的 Better Auth 实例，页面用 `airAccountClient()` 走完整的注册 / 绑定 / 登录流程。演示使用假 KMS 和 `rpId: "localhost"`，不会生成真实链上账户。

```sh
pnpm install
pnpm demo
```

打开 http://localhost:5199 ，按按钮顺序操作：邮箱密码注册 → 绑定 AirAccount Passkey → 退出 → 用 AirAccount Passkey 登录 → 查看状态。绑定和登录需要支持平台认证器（passkey）的浏览器，例如 Chrome / Safari（Touch ID）。
