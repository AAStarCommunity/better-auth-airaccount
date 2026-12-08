import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type PublicKeyCredentialCreationOptionsJSON,
  type WebAuthnCredential,
} from "@simplewebauthn/server";
import { describe, expect, it } from "vitest";
import { createSoftAuthenticator, withMismatchedId } from "./authenticator.js";
import { createFakeKms } from "./fake-kms.js";

const RP_ID = "aastar.io";
const ORIGIN = "https://cos72.aastar.io";

describe("soft authenticator", () => {
  it("注册能通过验证并给出公钥，断言计数器递增", async () => {
    const authenticator = createSoftAuthenticator();
    const regOptions = await generateRegistrationOptions({
      rpName: "AirAccount",
      rpID: RP_ID,
      userName: "ada@example.com",
      attestationType: "none",
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
    });
    const registration = await authenticator.register(regOptions);
    const verifiedReg = await verifyRegistrationResponse({
      response: registration,
      expectedChallenge: regOptions.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });
    expect(verifiedReg.verified).toBe(true);
    if (!verifiedReg.verified) {
      throw new Error("registration was not verified");
    }
    const credential = verifiedReg.registrationInfo.credential;
    expect(credential.publicKey.byteLength).toBeGreaterThan(0);
    expect(credential.id).toBe(registration.id);

    const authOptions = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: [{ id: credential.id, transports: ["internal"] }],
    });
    const assertion = await authenticator.authenticate(authOptions);
    const verifiedAuth = await verifyAuthenticationResponse({
      response: assertion,
      expectedChallenge: authOptions.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential,
    });
    expect(verifiedAuth.verified).toBe(true);
    expect(verifiedAuth.authenticationInfo.newCounter).toBe(credential.counter + 1);
    expect(assertion.response.userHandle).toBe(regOptions.user.id);
  });

  it("origin 或 rpId 被换掉后验证失败", async () => {
    const authenticator = createSoftAuthenticator();
    const regOptions = await generateRegistrationOptions({
      rpName: "AirAccount",
      rpID: RP_ID,
      userName: "ada@example.com",
    });
    const registration = await authenticator.register(regOptions);
    const verified = await verifyRegistrationResponse({
      response: registration,
      expectedChallenge: regOptions.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });
    if (!verified.verified) {
      throw new Error("registration was not verified");
    }
    const credential = verified.registrationInfo.credential;

    const evilOriginOptions = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: [{ id: credential.id }],
    });
    const evilOrigin = await authenticator.authenticate(evilOriginOptions, {
      origin: "https://evil.example",
    });
    await expect(
      verifyAuthenticationResponse({
        response: evilOrigin,
        expectedChallenge: evilOriginOptions.challenge,
        expectedOrigin: ORIGIN,
        expectedRPID: RP_ID,
        credential,
      }),
    ).rejects.toThrow(/origin/);

    const evilRpOptions = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: [{ id: credential.id }],
    });
    const evilRp = await authenticator.authenticate(evilRpOptions, { rpId: "evil.example" });
    await expect(
      verifyAuthenticationResponse({
        response: evilRp,
        expectedChallenge: evilRpOptions.challenge,
        expectedOrigin: ORIGIN,
        expectedRPID: RP_ID,
        credential,
      }),
    ).rejects.toThrow(/RP ID hash/);
  });

  it("signCount 回退时验证失败", async () => {
    const authenticator = createSoftAuthenticator();
    const regOptions = await generateRegistrationOptions({
      rpName: "AirAccount",
      rpID: RP_ID,
      userName: "ada@example.com",
    });
    const registration = await authenticator.register(regOptions);
    const verifiedReg = await verifyRegistrationResponse({
      response: registration,
      expectedChallenge: regOptions.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });
    if (!verifiedReg.verified) {
      throw new Error("registration was not verified");
    }
    const registered = verifiedReg.registrationInfo.credential;
    const firstOptions = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: [{ id: registered.id }],
    });
    const first = await authenticator.authenticate(firstOptions);
    const verifiedFirst = await verifyAuthenticationResponse({
      response: first,
      expectedChallenge: firstOptions.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential: registered,
    });
    expect(verifiedFirst.authenticationInfo.newCounter).toBeGreaterThan(registered.counter);

    const stored: WebAuthnCredential = {
      ...registered,
      counter: verifiedFirst.authenticationInfo.newCounter,
    };
    const rollbackOptions = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: [{ id: registered.id }],
    });
    const rolledBack = await authenticator.authenticate(rollbackOptions, { counter: stored.counter - 1 });
    await expect(
      verifyAuthenticationResponse({
        response: rolledBack,
        expectedChallenge: rollbackOptions.challenge,
        expectedOrigin: ORIGIN,
        expectedRPID: RP_ID,
        credential: stored,
      }),
    ).rejects.toThrow(/counter/);
  });

  it("fmt 为 packed 时验证失败", async () => {
    const authenticator = createSoftAuthenticator();
    const regOptions = await generateRegistrationOptions({
      rpName: "AirAccount",
      rpID: RP_ID,
      userName: "ada@example.com",
    });
    const registration = await authenticator.register(regOptions, { fmt: "packed" });
    await expect(
      verifyRegistrationResponse({
        response: registration,
        expectedChallenge: regOptions.challenge,
        expectedOrigin: ORIGIN,
        expectedRPID: RP_ID,
      }),
    ).rejects.toThrow(/Packed/);
  });

  it("crossOrigin 写入 clientDataJSON，不传时为 false", async () => {
    const authenticator = createSoftAuthenticator();
    const regOptions = await generateRegistrationOptions({
      rpName: "AirAccount",
      rpID: RP_ID,
      userName: "ada@example.com",
    });
    const registration = await authenticator.register(regOptions, { crossOrigin: true });
    expect(decodeClientData(registration.response.clientDataJSON).crossOrigin).toBe(true);
    const plainRegistration = await authenticator.register(regOptions);
    expect(decodeClientData(plainRegistration.response.clientDataJSON).crossOrigin).toBe(false);

    const authOptions = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: [{ id: registration.id }],
    });
    const assertion = await authenticator.authenticate(authOptions, { crossOrigin: true });
    expect(decodeClientData(assertion.response.clientDataJSON).crossOrigin).toBe(true);
    const plainAssertion = await authenticator.authenticate(authOptions);
    expect(decodeClientData(plainAssertion.response.clientDataJSON).crossOrigin).toBe(false);
  });

  it("userHandle 可覆盖，null 时省略字段", async () => {
    const authenticator = createSoftAuthenticator();
    const regOptions = await generateRegistrationOptions({
      rpName: "AirAccount",
      rpID: RP_ID,
      userName: "ada@example.com",
    });
    await authenticator.register(regOptions);
    const authOptions = await generateAuthenticationOptions({ rpID: RP_ID });
    const overridden = await authenticator.authenticate(authOptions, { userHandle: "other-handle" });
    expect(overridden.response.userHandle).toBe("other-handle");
    const omitted = await authenticator.authenticate(authOptions, { userHandle: null });
    expect(omitted.response.userHandle).toBeUndefined();
    expect("userHandle" in omitted.response).toBe(false);
    const kept = await authenticator.authenticate(authOptions);
    expect(kept.response.userHandle).toBe(regOptions.user.id);
  });

  it("withMismatchedId 只改外层 id", async () => {
    const authenticator = createSoftAuthenticator();
    const regOptions = await generateRegistrationOptions({
      rpName: "AirAccount",
      rpID: RP_ID,
      userName: "ada@example.com",
    });
    const registration = await authenticator.register(regOptions);
    const mismatched = withMismatchedId(registration, "not-the-raw-id");
    expect(mismatched.id).toBe("not-the-raw-id");
    expect(mismatched.rawId).toBe(registration.rawId);
    expect(registration.id).toBe(registration.rawId);
    await expect(
      verifyRegistrationResponse({
        response: mismatched,
        expectedChallenge: regOptions.challenge,
        expectedOrigin: ORIGIN,
        expectedRPID: RP_ID,
      }),
    ).rejects.toThrow(/base64url/);
  });
});

describe("fake kms", () => {
  it("BeginRegistration 之后 CompleteRegistration 记下钥匙", async () => {
    const kms = createFakeKms();
    const begin = await post(kms.fetch, "https://kms.example/v1/BeginRegistration", {
      UserName: "ada",
      UserDisplayName: "Ada",
      Description: "laptop",
    });
    expect(begin.status).toBe(200);
    const started = asBegin(await readJson(begin));
    expect(started.Options.rp).toEqual({ id: RP_ID, name: "AirAccount" });
    expect(started.Options.user.name).toBe("ada");
    expect(started.Options.user.displayName).toBe("Ada");
    expect(started.Options.pubKeyCredParams).toEqual([{ type: "public-key", alg: -7 }]);
    expect(started.Options.timeout).toBe(60000);
    expect(started.Options.attestation).toBe("none");
    expect(started.Options.authenticatorSelection).toEqual({
      residentKey: "required",
      userVerification: "required",
    });

    const authenticator = createSoftAuthenticator();
    const credential = await authenticator.register(started.Options);
    const complete = await post(kms.fetch, "https://kms.example/api/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: credential,
      Description: "laptop",
    });
    expect(complete.status).toBe(200);
    const finished = asComplete(await readJson(complete));
    expect(finished.Status).toBe("ACTIVE");
    expect(finished.CredentialId).toBe(credential.id);
    expect(finished.KeyId.startsWith("key-")).toBe(true);
    expect(kms.keys.get(finished.KeyId)).toBe(credential.id);
    const recorded = kms.calls[0];
    if (recorded === undefined) {
      throw new Error("missing BeginRegistration call");
    }
    expect(recorded.path).toBe("/v1/BeginRegistration");
    expect(recorded.headers["content-type"]).toBe("application/json");
  });

  it("未知 ChallengeId 返回 400", async () => {
    const kms = createFakeKms();
    const response = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: "missing",
      Credential: { id: "cred" },
    });
    expect(response.status).toBe(400);
    expect(await readJson(response)).toEqual({ error: "unknown challenge" });
  });

  it("Credential 不带 challenge 时 CompleteRegistration 返回 400", async () => {
    const kms = createFakeKms();
    const started = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    const response = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: { id: "cred-1" },
    });
    expect(response.status).toBe(400);
    expect(kms.keys.size).toBe(0);
  });

  it("failNextComplete 只让下一次登记返回 500", async () => {
    const kms = createFakeKms();
    const started = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    kms.failNextComplete();
    const failed = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: credentialFor(started, "cred-1"),
    });
    expect(failed.status).toBe(500);
    expect(kms.keys.size).toBe(0);
    const retried = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: credentialFor(started, "cred-1"),
    });
    expect(retried.status).toBe(200);
    expect(kms.keys.size).toBe(1);
  });

  it("setRpId 改写 BeginRegistration 的 rp.id，其他路径返回 404", async () => {
    const kms = createFakeKms();
    kms.setRpId("evil.example");
    const started = asBegin(
      await readJson(await post(kms.fetch, "https://kms.example/tenant/BeginRegistration", { UserName: "ada" })),
    );
    expect(started.Options.rp.id).toBe("evil.example");
    const missing = await post(kms.fetch, "https://kms.example/Other", {});
    expect(missing.status).toBe(404);
  });

  it("clientDataJSON 的 challenge 与 ChallengeId 不一致时返回 400", async () => {
    const kms = createFakeKms();
    const started = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    const mismatched = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: {
        id: "cred-1",
        response: {
          clientDataJSON: Buffer.from(
            JSON.stringify({
              type: "webauthn.create",
              challenge: "wrong-challenge",
              origin: ORIGIN,
              crossOrigin: false,
            }),
          ).toString("base64url"),
        },
      },
    });
    expect(mismatched.status).toBe(400);
    expect(await readJson(mismatched)).toEqual({ error: "challenge mismatch" });
    expect(kms.keys.size).toBe(0);

    const authenticator = createSoftAuthenticator();
    const credential = await authenticator.register(started.Options);
    const matched = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: credential,
    });
    expect(matched.status).toBe(200);
  });

  it("setNextCompleteReply 只替换下一次 CompleteRegistration", async () => {
    const kms = createFakeKms();
    kms.setNextCompleteReply(null);
    const started = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    const injected = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: credentialFor(started, "cred-1"),
    });
    expect(injected.status).toBe(200);
    expect(await readJson(injected)).toBeNull();
    expect(kms.keys.size).toBe(0);

    kms.setNextCompleteReply({ KeyId: "" }, 202);
    const emptyKey = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: "ignored",
      Credential: { id: "cred-1" },
    });
    expect(emptyKey.status).toBe(202);
    expect(await readJson(emptyKey)).toEqual({ KeyId: "" });

    const normal = await post(kms.fetch, "https://kms.example/CompleteRegistration", {
      ChallengeId: started.ChallengeId,
      Credential: credentialFor(started, "cred-1"),
    });
    expect(normal.status).toBe(200);
    expect(kms.keys.size).toBe(1);
  });

  it("redirectNext 让下一次请求返回重定向和空 body", async () => {
    const kms = createFakeKms();
    kms.redirectNext("https://evil.example/away");
    const redirected = await kms.fetch("https://kms.example/BeginRegistration", {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(redirected.status).toBe(307);
    expect(redirected.headers.get("location")).toBe("https://evil.example/away");
    expect(await redirected.text()).toBe("");

    const began = await post(kms.fetch, "https://kms.example/BeginRegistration", {});
    expect(began.status).toBe(200);

    kms.redirectNext("https://evil.example/tmp", 302);
    const custom = await kms.fetch("https://kms.example/CompleteRegistration", { method: "GET" });
    expect(custom.status).toBe(302);
    expect(custom.headers.get("location")).toBe("https://evil.example/tmp");
    expect(await custom.text()).toBe("");
  });

  it("setResidentKey 改写或去掉 residentKey", async () => {
    const kms = createFakeKms();
    kms.setResidentKey("preferred");
    const preferred = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    expect(preferred.Options.authenticatorSelection).toEqual({
      residentKey: "preferred",
      userVerification: "required",
    });
    kms.setResidentKey("discouraged");
    const discouraged = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    expect(discouraged.Options.authenticatorSelection?.residentKey).toBe("discouraged");
    kms.setResidentKey(undefined);
    const removed = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    expect(removed.Options.authenticatorSelection).toEqual({ userVerification: "required" });
    kms.setResidentKey("required");
    const restored = asBegin(await readJson(await post(kms.fetch, "https://kms.example/BeginRegistration", {})));
    expect(restored.Options.authenticatorSelection?.residentKey).toBe("required");
  });
});

/** A minimal credential whose clientDataJSON carries the challenge the fake KMS issued. */
function credentialFor(started: { Options: PublicKeyCredentialCreationOptionsJSON }, id: string) {
  const clientData = Buffer.from(JSON.stringify({ challenge: started.Options.challenge })).toString("base64url");
  return { id, response: { clientDataJSON: clientData } };
}

function post(fetchImpl: typeof fetch, url: string, body: unknown): Promise<Response> {
  return fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

async function readJson(response: Response): Promise<unknown> {
  return (await response.json()) as unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asBegin(value: unknown): { ChallengeId: string; Options: PublicKeyCredentialCreationOptionsJSON } {
  if (!isRecord(value) || typeof value.ChallengeId !== "string" || !isCreationOptions(value.Options)) {
    throw new Error("BeginRegistration response has an unexpected shape");
  }
  return { ChallengeId: value.ChallengeId, Options: value.Options };
}

function asComplete(value: unknown): { KeyId: string; CredentialId: string; Status: string } {
  if (
    !isRecord(value) ||
    typeof value.KeyId !== "string" ||
    typeof value.CredentialId !== "string" ||
    typeof value.Status !== "string"
  ) {
    throw new Error("CompleteRegistration response has an unexpected shape");
  }
  return { KeyId: value.KeyId, CredentialId: value.CredentialId, Status: value.Status };
}

function decodeClientData(encoded: string): Record<string, unknown> {
  const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as unknown;
  if (!isRecord(parsed)) {
    throw new Error("clientDataJSON is not an object");
  }
  return parsed;
}

function isCreationOptions(value: unknown): value is PublicKeyCredentialCreationOptionsJSON {
  if (!isRecord(value) || !isRecord(value.rp) || typeof value.rp.name !== "string") {
    return false;
  }
  if (value.rp.id !== undefined && typeof value.rp.id !== "string") {
    return false;
  }
  if (!isRecord(value.user)) {
    return false;
  }
  if (
    typeof value.user.id !== "string" ||
    typeof value.user.name !== "string" ||
    typeof value.user.displayName !== "string" ||
    typeof value.challenge !== "string" ||
    !Array.isArray(value.pubKeyCredParams)
  ) {
    return false;
  }
  return value.pubKeyCredParams.every((param) => {
    return isRecord(param) && param.type === "public-key" && param.alg === -7;
  });
}
