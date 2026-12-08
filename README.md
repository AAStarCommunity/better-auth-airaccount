# @aastar/better-auth-airaccount

A [Better Auth](https://better-auth.com) plugin that lets users **sign in with an AirAccount**: a passkey whose WebAuthn `rpId` is fixed to `aastar.io` and whose on-chain private key is generated and held inside a KMS TEE (trusted execution environment).

The plugin is designed to run inside an identity provider — AAStar's Passport (`https://cos72.aastar.io/passport`, Cloudflare Workers + D1) — so that downstream apps can offer "Sign in with AirAccount" over OIDC.

## Security model

- **Sign-in never touches the KMS and never produces an on-chain signature.** At registration the plugin verifies the WebAuthn registration response itself and stores the passkey *public key* in its own table. At sign-in it verifies the assertion locally against that stored public key. The KMS is only called during registration (`BeginRegistration` / `CompleteRegistration`), where it generates the on-chain key inside the TEE and binds it to the credential.
- The passkey public key lives at the identity provider; the on-chain private key lives in the KMS TEE. Neither side can sign alone.
- Passkeys cannot create users (Passport rule): registering an AirAccount passkey requires an existing, fresh session (email OTP / Google / GitHub first).
- Challenges are single-use (consumed on first verify), expire (`challengeTtlSeconds`, default 300 s), and are bound to the session user at registration.
- Sign-in errors do not distinguish "unknown credential" from "verification failed" (both 401), and responses never include the stored public key.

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

`origins` must be non-empty and every entry must be `https` (`localhost` excepted); `kms.endpoint` must be `https` (`localhost` excepted). Invalid options throw at startup.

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

`/airaccount/register/*` and `/airaccount/sign-in/*` are rate-limited to 10 requests per 60 seconds. Error codes are exported as `AIRACCOUNT_ERROR_CODES`.

## Database

The plugin adds one model, `airAccountPasskey`:

| Field | Type | Notes |
| --- | --- | --- |
| `userId` | string | references `user.id`, indexed |
| `credentialId` | string | unique, the WebAuthn credential id |
| `publicKey` | string | base64url-encoded COSE public key |
| `counter` | number | WebAuthn signature counter |
| `transports` | string \| null | comma-separated |
| `kmsEndpoint` | string | KMS base URL used at registration |
| `kmsKeyId` | string | `KeyId` returned by KMS `CompleteRegistration` |
| `address` | string \| null | on-chain address (empty in phase 1) |
| `chainId` | number \| null | on-chain chain id (empty in phase 1) |
| `createdAt` | date | |

A successful registration also creates an `account` row with `providerId: "airaccount"` and `accountId = credentialId`.

## Why the rpId must be under `aastar.io`

The WebAuthn `rpId` is the security boundary of a passkey: any origin under the rpId (e.g. `https://cos72.aastar.io` for rpId `aastar.io`) can invoke ceremonies for it, and no other site can. Fixing the rpId to `aastar.io` means every AAStar service shares one credential namespace while unrelated domains are cryptographically excluded. Other domains that want AirAccount sign-in should federate through Passport over OIDC rather than minting their own rpId.

## Phase 2 (not implemented yet)

Creating the on-chain smart account (passkey-at-birth) and 2-of-3 guardian recovery are planned for phase 2. Both need a relayer to submit transactions, because the identity provider must never hold an on-chain private key. Until then `address` and `chainId` stay empty.

## Known limitations

- If the KMS completes a registration but writing the passkey row then fails, the KMS keeps a key that no row points to. Nothing can sign with it without that passkey, but it is not cleaned up.
- Passkeys registered before this plugin (for example by YetAnotherAA) are not known to it: their public keys live only in the KMS. They need to be registered again, or imported once the KMS exposes a read-only public-key lookup.
