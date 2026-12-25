# @aastar/better-auth-airaccount

A [Better Auth](https://better-auth.com) plugin that lets users **sign in with an AirAccount**: a passkey whose WebAuthn `rpId` is fixed to `aastar.io` and whose on-chain private key is generated and held inside a KMS TEE (trusted execution environment).

The plugin is designed to run inside an identity provider — AAStar's Passport (`https://passport.aastar.io`, Cloudflare Workers + D1) — so that downstream apps can offer "Sign in with AirAccount" over OIDC.

## Integration（社区网站接入）

Status: test release (Sepolia, `0.1.0-alpha`). The live overview, the list of connected sites and an interactive prompt generator are at **https://passport.aastar.io**. A working community site: **https://cos72.aastar.io** (demo only). For now `wallet_address` is returned only for people who already have an AirAccount; creating one from Passport is not live yet.

1. **Apply.** Sign in at https://passport.aastar.io/apply and submit your community's name, description, website and callback URL (`https://<your-site>/api/auth/callback/airaccount` for Better Auth sites). An admin reviews it and emails you a `client_id`.
2. **Hand it to an AI.** Give your coding assistant the prompt below (or generate it on the home page with your `client_id` filled in).
3. **Deploy and check.** Click "Sign in with AirAccount", finish sign-in and consent on Passport, and you return signed in. A `redirect_uri` error means the callback differs from the one you registered.

```text
Add "Sign in with AirAccount" to this site.
Reference: https://github.com/AAStarCommunity/better-auth-airaccount (README section "Relying party";
examples/community-site-worker is a complete, deployable site)
Issuer: https://passport.aastar.io
Discovery: https://passport.aastar.io/.well-known/openid-configuration
client_id: <your client_id>
Callback URL: https://<your-site>/api/auth/callback/airaccount
If the site already uses Better Auth: install @aastar/better-auth-airaccount and add
genericOAuth({ config: [airAccountProvider({ clientId })] }) (import from
"@aastar/better-auth-airaccount/provider"); the button calls
authClient.signIn.social({ provider: "airaccount", callbackURL: "/" }).
Otherwise use the project's existing OAuth/OIDC library: authorization code + PKCE S256,
public client (no secret), scope "openid wallet".
Read the wallet address only from the verified ID token's wallet_address claim (with chain_id);
never accept it from the browser.
Tell me which environment variables to set when done.
```

No site yet? Copy `examples/community-site-worker` and follow its README (create a D1 database, set `BETTER_AUTH_SECRET`, `wrangler deploy`).

What you get: users sign in with a passkey (no passwords to store, reset or leak), one account across connected communities, the site never receives the user's email, and — after consent — a verified AirAccount wallet address for points, airdrops or token/SBT gating. Standard OIDC, open source, no lock-in.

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

### Login-only mode

With `loginOnly: true` a passkey is only a sign-in method. The plugin creates the registration challenge and verifies the response itself, never calls the KMS, and stores `kmsEndpoint` and `kmsKeyId` as `null`. Such a passkey has no address, so it never produces wallet claims. Only ES256 (P-256) keys are accepted, because that is what a KMS wallet created later from the stored public key would need. `loginOnly` cannot be combined with `kms`, and a challenge made in one mode is rejected in the other.

```ts
airAccount({
  loginOnly: true,
  origins: ["https://passport.idoris.ai"],
  // Origins outside the rpId (aastar.io) must also be listed here, exactly.
  relatedOrigins: ["https://passport.idoris.ai"],
  // Adding or deleting a passkey needs a session at most 10 minutes old.
  registrationFreshAgeSeconds: 600,
  onPasskeyAdded: async ({ user, createdAt }, ctx) => {
    await sendPasskeyAddedMail(user.email, createdAt, ctx.request?.headers.get("accept-language"));
  },
  onPasskeyRemoved: async ({ user, removedAt }, ctx) => {
    await sendPasskeyRemovedMail(user.email, removedAt, ctx.request?.headers.get("accept-language"));
  },
});
```

- **`relatedOrigins`** uses [WebAuthn Related Origin Requests](https://www.w3.org/TR/webauthn-3/#sctn-related-origins). Entries must be bare `https` origins without wildcards and must also be in `origins`. The rpId has to agree: `https://aastar.io/.well-known/webauthn` must return the following as `application/json`, or browsers refuse the ceremony. In KMS mode, set `kms.origin` to an origin on the rpId if `origins[0]` is a related origin.

  ```json
  { "origins": ["https://passport.idoris.ai"] }
  ```

- **`registrationFreshAgeSeconds`** applies to `/airaccount/register/*` and `/airaccount/passkeys/delete`, on top of Better Auth's `session.freshAge`. An older session gets 403 `SESSION_NOT_FRESH`. Works in both modes; unset means no extra limit.
- **`onPasskeyAdded` / `onPasskeyRemoved`** are awaited after the change is stored, in both modes. If one throws, the request still succeeds and only the error name is logged; catch errors in the callback to log more. In login-only mode `/unlink-account` refuses a passkey (`PASSKEY_UNLINK_NOT_ALLOWED`); delete it with `/airaccount/passkeys/delete`. In KMS mode `/unlink-account` still works as before: it does not call `onPasskeyRemoved` or revoke sessions.

Existing databases need a migration that makes `airAccountPasskey.kmsEndpoint` and `airAccountPasskey.kmsKeyId` nullable. SQLite and D1 cannot drop `NOT NULL` from a column, so rebuild the table there: create the new table, copy the rows, replace the old one, and keep the unique constraint, foreign key and index.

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

// Deletes one of the user's passkeys and ends their other sessions:
await authClient.deleteAirAccountPasskey({ credentialId });
```

## Endpoints

| Method | Path | Session | Description |
| --- | --- | --- | --- |
| POST | `/airaccount/register/options` | required (fresh) | Calls KMS `BeginRegistration` (not in login-only mode), returns `{ challengeId, options }` |
| POST | `/airaccount/register/verify` | required (fresh) | Verifies the registration locally, calls KMS `CompleteRegistration` (not in login-only mode), stores the passkey |
| POST | `/airaccount/sign-in/options` | no | Returns discoverable-credential authentication options `{ challengeId, options }` |
| POST | `/airaccount/sign-in/verify` | no | Verifies the assertion locally, creates a session + `set-cookie` |
| GET | `/airaccount/status` | required | Lists the current user's passkeys (no public key / counter) |
| POST | `/airaccount/passkeys/delete` | required (fresh) | Body `{ credentialId }`. Deletes the user's passkey and its account row, even if it is their only account, then revokes all their other sessions |

`/airaccount/register/*`, `/airaccount/sign-in/*` and `/airaccount/passkeys/delete` are rate-limited to 10 requests per 60 seconds by default. Error codes are exported as `AIRACCOUNT_ERROR_CODES`.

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
| `userHandle` | string | the KMS `Options.user.id` at registration (32 random bytes in login-only mode); must be echoed in every sign-in assertion |
| `kmsEndpoint` | string \| null | KMS base URL used at registration; null for a login-only passkey |
| `kmsKeyId` | string \| null | `KeyId` returned by KMS `CompleteRegistration`; null for a login-only passkey |
| `address` | string \| null | on-chain address (empty in phase 1) |
| `chainId` | number \| null | on-chain chain id (empty in phase 1) |
| `createdAt` | date | |

A successful registration also creates an `account` row with `providerId: "airaccount"` and `accountId = credentialId`. The passkey row and the account row are written in one transaction (`runWithTransaction` from `@better-auth/core/context`); if either write fails, nothing is persisted and the endpoint returns 500 `REGISTRATION_PERSIST_FAILED` (adapters without real transaction support additionally delete the just-written passkey row in the error path). If the KMS already issued a key at that point, that key is orphaned — see Known limitations.

## Why the rpId must be under `aastar.io`

The WebAuthn `rpId` is the security boundary of a passkey: any origin under the rpId (e.g. `https://cos72.aastar.io` for rpId `aastar.io`) can invoke ceremonies for it, and no other site can unless `aastar.io` lists it as a related origin (see [Login-only mode](#login-only-mode)). Fixing the rpId to `aastar.io` means every AAStar service shares one credential namespace while unrelated domains are cryptographically excluded. Other domains that want AirAccount sign-in should federate through Passport over OIDC rather than minting their own rpId.

## Phase 2 (not implemented yet)

Creating the on-chain smart account (passkey-at-birth) and 2-of-3 guardian recovery are planned for phase 2. Both need a relayer to submit transactions, because the identity provider must never hold an on-chain private key. Until then `address` and `chainId` stay empty.

## Known limitations

- **RP discovery (Better Auth 1.7.28)**. Setting `discoveryHeaders` limits discovery redirects to the same origin. `GenericOAuthConfig` has no custom discovery fetch or expected-issuer option. Better Auth checks the signed token's `iss` against the discovered issuer, and this helper checks the same claim against the normalized configured issuer. A mismatch fails login, but the check happens after discovery and code exchange. Only use a trusted discovery URL and control the endpoints and JWKS URI that it publishes.
- **Direct ID tokens (Better Auth 1.7.28)**. The OAuth core has a `disableIdTokenSignIn` option, but `genericOAuth` does not expose or forward it. Both `/sign-in/social` and `/link-social` accept a direct `idToken` with a caller-supplied optional nonce. Use a separate `client_id` for each site. For code-only deployments, reject AirAccount requests containing `idToken` on both routes in server middleware. Keep the authorization-code flow with PKCE and server-generated nonce binding.
- If the KMS completes a registration but the transactional write of the passkey + account rows then fails (500 `REGISTRATION_PERSIST_FAILED`), the KMS keeps a key that no row points to. Nothing can sign with it without that passkey, but the key cannot be recycled and is not cleaned up.
- On Cloudflare D1 the Better Auth Kysely adapter has no interactive transactions, so the two registration writes are not atomic there. If the Worker stops between them, a passkey row without an account binding remains: it cannot sign in (sign-in and wallet claims require the binding), but it blocks registering the same credential again until it is removed.
- KMS key derivation is asynchronous (`Status` becomes `ready` later). Phase 1 only stores the key id; anything that signs with the key (phase 2) must wait for `ready` first.
- The table layout is not stable before 1.0. There is no migration path between 0.x versions; this package has not been deployed anywhere yet.
- Passkeys registered before this plugin (for example by YetAnotherAA) are not known to it: their public keys live only in the KMS. They need to be registered again, or imported once the KMS exposes a read-only public-key lookup.

## Relying party: add "Sign in with AirAccount"

This package's server plugin runs **inside Passport**. A community site does not embed that plugin. It adds AirAccount the same way it adds "Sign in with Google": Better Auth's `genericOAuth` plugin, plus one provider config.

Until Better Auth ships a built-in AirAccount provider, use this helper. After it is upstream, delete the helper and switch to the built-in provider; keep `providerId: "airaccount"`.

```ts
import { betterAuth } from "better-auth";
import { genericOAuth } from "better-auth/plugins";
import { airAccountProvider } from "@aastar/better-auth-airaccount/provider";
export const auth = betterAuth({ plugins: [genericOAuth({ config: [airAccountProvider({
  clientId: process.env.AIRACCOUNT_CLIENT_ID!, clientSecret: process.env.AIRACCOUNT_CLIENT_SECRET })] })] });
```

`issuer` defaults to `https://passport.aastar.io`. The helper strips trailing slashes and rejects queries and fragments. It always sets `requireIdTokenVerification: true`. Better Auth skips the provider if discovery lacks a usable issuer or JWKS URI. `scopes` default to `openid` and `wallet`, and PKCE defaults to on. On Better Auth 1.7 the button is `authClient.signIn.social({ provider: "airaccount", callbackURL: "/" })`.

**Keep one fixed AirAccount issuer per database.** Better Auth looks up accounts by `(providerId, accountId)`. This helper fixes `providerId` to `"airaccount"` and uses `sub` as the account ID. Switching issuers in place could sign a user into an existing account with the same `sub`. Use separate databases or migrate and verify account bindings before switching.

### Reserving placeholder emails

Passport supplies `sub` without an email. For Better Auth's required email field, the helper takes the first 32 lowercase hex characters of SHA-256 over UTF-8 `issuer + "\n" + sub` and appends `@airaccount.invalid`. It uses the normalized issuer and the original case-sensitive subject, and always reports `emailVerified: false`.

Anyone who knows the issuer and subject can compute this address. If another registration or email-change route lets someone claim it first, the legitimate user's first sign-in can be blocked. Import `isAirAccountPlaceholderEmail` from `@aastar/better-auth-airaccount/provider` and reject addresses for which it returns `true` on those routes. It matches the entire reserved domain case-insensitively, including arbitrary local parts. The package does not enforce this on other routes.

### Linking an existing account

For Better Auth 1.7.28, add the following `account` option to the same server configuration as `genericOAuth`. Keep all three settings together.

```ts
import { betterAuth } from "better-auth";
import { genericOAuth } from "better-auth/plugins";
import { airAccountProvider } from "@aastar/better-auth-airaccount/provider";

export const auth = betterAuth({
  // Include your database configuration here.
  account: {
    accountLinking: {
      trustedProviders: ["airaccount"],
      disableImplicitLinking: true,
      allowDifferentEmails: true,
    },
  },
  plugins: [genericOAuth({ config: [airAccountProvider({
    clientId: process.env.AIRACCOUNT_CLIENT_ID!,
    clientSecret: process.env.AIRACCOUNT_CLIENT_SECRET,
  })] })],
});
```

Better Auth requires trust to link a provider with an unverified email. The placeholder normally differs from the user's local email, so explicit linking also needs `allowDifferentEmails`. With `disableImplicitLinking`, even an unlinked AirAccount identity that supplies the same email as a verified local user gets `account_not_linked` on sign-in. These two flags apply to all providers in this configuration.

After the user reauthenticates with their existing account, call `linkAirAccount()` from the browser's **Link AirAccount** button while the session is active.

```ts
import { createAuthClient } from "better-auth/client";

const authClient = createAuthClient();
export function linkAirAccount() {
  return authClient.linkSocial({ provider: "airaccount", callbackURL: "/settings" });
}
```

This starts `POST /api/auth/link-social`. Better Auth completes the link at `/api/auth/callback/airaccount`. On subsequent visits, `authClient.signIn.social({ provider: "airaccount", callbackURL: "/" })` signs the user into the linked account. The helper leaves `overrideUserInfo` unset so repeat logins preserve the local email, verification status and name.

### Displaying wallet claims

With the `wallet` scope, Passport may include `wallet_address` and `chain_id`. Missing or invalid wallet fields become `null` independently. Addresses require `0x` followed by 40 hex digits. Chain IDs must be positive integers and are stored as decimal strings.

Use the following pattern from [demo/rp/auth.ts](demo/rp/auth.ts) to show these fields on the session user. Better Auth 1.7.28 filters `input: false` fields from both client input and OAuth profile mapping. The account hooks copy claims from the ID token that Better Auth just verified. Keep `account.updateAccountOnSignIn` enabled (the default) so repeat logins also run the update hook.

```ts
import type { GenericEndpointContext } from "@better-auth/core";
import { betterAuth, type Account } from "better-auth";
import { genericOAuth } from "better-auth/plugins";
import { airAccountProvider, airAccountWalletFromAccount } from "@aastar/better-auth-airaccount/provider";

async function syncWallet(account: Account, ctx: GenericEndpointContext | null) {
  if (!ctx || !["/callback/:id", "/sign-in/social", "/link-social"].includes(ctx.path)) return;
  const wallet = airAccountWalletFromAccount(account);
  if (wallet) await ctx.context.internalAdapter.updateUser(account.userId, wallet);
}

export const auth = betterAuth({
  // Include your database configuration here.
  user: {
    additionalFields: {
      walletAddress: { type: "string", required: false, input: false },
      chainId: { type: "string", required: false, input: false },
    },
  },
  databaseHooks: {
    account: { create: { after: syncWallet }, update: { after: syncWallet } },
  },
  plugins: [genericOAuth({ config: [airAccountProvider({
    clientId: process.env.AIRACCOUNT_CLIENT_ID!,
    clientSecret: process.env.AIRACCOUNT_CLIENT_SECRET,
  })] })],
});
```

`airAccountWalletFromAccount` requires `providerId === "airaccount"` and decodes `account.idToken` without verifying its signature or freshness. **Wallet fields are display data and do not prove ownership.** For asset or permission decisions, verify the current wallet binding and authorization on the server using trusted, up-to-date data.

### Run the community demo

```sh
pnpm demo:rp
```

`demo/rp` is a separate in-memory community site on http://localhost:5299 (`AIRACCOUNT_ISSUER` defaults to `http://localhost:8787`, `AIRACCOUNT_CLIENT_ID` to `airaccount-demo-web`).

## 本地演示

`demo/` 目录是一个本地浏览器演示：Vite dev server（端口 5199）把 `/api/auth/*` 转发给一个内存数据库 + 假 KMS 的 Better Auth 实例，页面用 `airAccountClient()` 走完整的注册 / 绑定 / 登录流程。演示使用假 KMS 和 `rpId: "localhost"`，不会生成真实链上账户。

```sh
pnpm install
pnpm demo
```

打开 http://localhost:5199 ，按按钮顺序操作：邮箱密码注册 → 绑定 AirAccount Passkey → 退出 → 用 AirAccount Passkey 登录 → 查看状态。绑定和登录需要支持平台认证器（passkey）的浏览器，例如 Chrome / Safari（Touch ID）。

## 跨站浏览器 E2E

`pnpm e2e` 在本机起五样东西：回环收信、回环假 KMS、idoris-passport（`AIRACCOUNT=on`，wrangler dev + 本地 D1，`localhost:8787`）、社区站（`demo/rp`，`localhost:5299`），以及带 CDP 虚拟认证器的 Chromium。`PASSPORT_DIR` 指向带 AirAccount 支持的 idoris-passport 检出（默认 `../../iDoris-ai/idoris-passport-airaccount`）。

每次运行都为 D1 迁移和 Wrangler 开发服务器指定同一个临时持久化目录，通过 `--var` 传入测试变量。脚本跳过 Passport 检出目录中的本地变量文件，退出时只清理本次创建的临时目录。

用例覆盖邮箱验证码登录、绑定 Passkey、清除 cookie 后用 Passkey 登录同一用户，以及新浏览器缺少 Passkey 时的错误提示。第 4 步检查社区站无法跨域读取 Passport 登录选项，再独立获取挑战并在社区站发起 WebAuthn。若浏览器返回断言，Passport 必须以 401 拒绝。最后要求 Passport 会话查询返回 HTTP 200 和 JSON `null`。失败时截图在 `e2e/artifacts/`。
