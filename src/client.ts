import {
  startAuthentication,
  startRegistration,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/browser";
import type { BetterFetch } from "better-auth/client";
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
 * Client plugin for `airAccount()`. Provides two actions that wrap the
 * WebAuthn ceremonies:
 *
 * - `registerAirAccount()` — requires an existing session (Passport rule:
 *   a passkey never creates a user).
 * - `signInWithAirAccount()` — no session needed, creates one on success.
 */
export const airAccountClient = () => {
  return {
    id: "airaccount",
    $InferServerPlugin: {} as AirAccountServerPlugin,
    getActions: ($fetch: BetterFetch) => ({
      registerAirAccount: async (fetchOptions?: Record<string, unknown>) => {
        const options = await $fetch("/airaccount/register/options", {
          method: "POST",
          throw: false,
          ...fetchOptions,
        });
        if (!options.data) return options;
        const { challengeId, options: creationOptions } = options.data as RegisterOptionsResponse;
        const credential = await startRegistration({ optionsJSON: creationOptions });
        const { clientExtensionResults: _clientExtensionResults, ...response } = credential;
        return $fetch("/airaccount/register/verify", {
          method: "POST",
          body: { challengeId, response: response as RegistrationResponseJSON },
          throw: false,
          ...fetchOptions,
        });
      },
      signInWithAirAccount: async (fetchOptions?: Record<string, unknown>) => {
        const options = await $fetch("/airaccount/sign-in/options", {
          method: "POST",
          throw: false,
          ...fetchOptions,
        });
        if (!options.data) return options;
        const { challengeId, options: requestOptions } = options.data as SignInOptionsResponse;
        const assertion = await startAuthentication({ optionsJSON: requestOptions });
        const { clientExtensionResults: _clientExtensionResults, ...response } = assertion;
        return $fetch("/airaccount/sign-in/verify", {
          method: "POST",
          body: { challengeId, response: response as AuthenticationResponseJSON },
          throw: false,
          ...fetchOptions,
        });
      },
    }),
  };
};
