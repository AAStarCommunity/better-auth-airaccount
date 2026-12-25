import {
  startAuthentication,
  startRegistration,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/browser";
import type { BetterFetch, ClientStore } from "better-auth/client";
import type { airAccount } from "./index.js";

export type AirAccountServerPlugin = ReturnType<typeof airAccount>;

interface RegisterOptionsResponse {
  challengeId: string;
  options: PublicKeyCredentialCreationOptionsJSON;
}

interface SignInOptionsResponse {
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

/**
 * Only these caller-supplied fetch fields are passed through; method, body and
 * `throw` are always controlled by the plugin.
 */
/** The per-call options the actions accept; method, body and throw are fixed. */
export interface AirAccountActionOptions {
  headers?: HeadersInit;
  signal?: AbortSignal;
}

function safeFetchOptions(fetchOptions?: AirAccountActionOptions): Record<string, unknown> {
  if (!fetchOptions || typeof fetchOptions !== "object") return {};
  const safe: Record<string, unknown> = {};
  if (fetchOptions.headers !== undefined) safe.headers = fetchOptions.headers;
  if (fetchOptions.signal !== undefined) safe.signal = fetchOptions.signal;
  return safe;
}

/**
 * Client plugin for `airAccount()`. Provides two actions that wrap the
 * WebAuthn ceremonies:
 *
 * - `registerAirAccount()` — requires an existing session (Passport rule:
 *   a passkey never creates a user).
 * - `signInWithAirAccount()` — no session needed, creates one on success.
 *
 * and `deleteAirAccountPasskey()`, which removes one of the user's passkeys and
 * ends their other sessions.
 */
export const airAccountClient = () => {
  return {
    id: "airaccount",
    $InferServerPlugin: {} as AirAccountServerPlugin,
    getActions: ($fetch: BetterFetch, $store: ClientStore) => ({
      registerAirAccount: async (fetchOptions?: AirAccountActionOptions) => {
        const options = await $fetch("/airaccount/register/options", {
          method: "POST",
          throw: false,
          ...safeFetchOptions(fetchOptions),
        });
        if (!options.data) return options;
        const { challengeId, options: creationOptions } = options.data as RegisterOptionsResponse;
        const credential = await startRegistration({ optionsJSON: creationOptions });
        const verified = await $fetch("/airaccount/register/verify", {
          method: "POST",
          body: { challengeId, response: credential as RegistrationResponseJSON },
          throw: false,
          ...safeFetchOptions(fetchOptions),
        });
        if (verified.data) $store.notify("$sessionSignal");
        return verified;
      },
      signInWithAirAccount: async (fetchOptions?: AirAccountActionOptions) => {
        const options = await $fetch("/airaccount/sign-in/options", {
          method: "POST",
          throw: false,
          ...safeFetchOptions(fetchOptions),
        });
        if (!options.data) return options;
        const { challengeId, options: requestOptions } = options.data as SignInOptionsResponse;
        const assertion = await startAuthentication({ optionsJSON: requestOptions });
        const verified = await $fetch("/airaccount/sign-in/verify", {
          method: "POST",
          body: { challengeId, response: assertion as AuthenticationResponseJSON },
          throw: false,
          ...safeFetchOptions(fetchOptions),
        });
        if (verified.data) $store.notify("$sessionSignal");
        return verified;
      },
      deleteAirAccountPasskey: async (
        { credentialId }: { credentialId: string },
        fetchOptions?: AirAccountActionOptions,
      ) =>
        $fetch("/airaccount/passkeys/delete", {
          method: "POST",
          body: { credentialId },
          throw: false,
          ...safeFetchOptions(fetchOptions),
        }),
    }),
  };
};
