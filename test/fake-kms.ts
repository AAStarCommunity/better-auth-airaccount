import { randomBytes } from "node:crypto";
import type {
  AuthenticatorSelectionCriteria,
  PublicKeyCredentialCreationOptionsJSON,
} from "@simplewebauthn/server";

type ResidentKey = NonNullable<AuthenticatorSelectionCriteria["residentKey"]>;

export interface FakeKmsCall {
  path: string;
  headers: Record<string, string>;
  body: unknown;
}

export interface FakeKms {
  fetch: typeof fetch;
  calls: FakeKmsCall[];
  /** 下一次 CompleteRegistration 返回 HTTP 500（测失败路径），用一次后复位 */
  failNextComplete(): void;
  /** 让 BeginRegistration 返回的 options.rp.id 改成这个值（测错误 rpId） */
  setRpId(rpId: string): void;
  /** 下一次 CompleteRegistration 不走正常逻辑，按 status（默认 200）返回这个 JSON，用一次后复位 */
  setNextCompleteReply(body: unknown, status?: number): void;
  /** 下一次任意请求返回 status（默认 307）、Location 头和空 body，用一次后复位 */
  redirectNext(location: string, status?: number): void;
  /** BeginRegistration 的 authenticatorSelection.residentKey；undefined 表示去掉该字段 */
  setResidentKey(value: "required" | "preferred" | "discouraged" | undefined): void;
  /** 已完成登记的钥匙：KeyId -> CredentialId */
  keys: Map<string, string>;
}

export function createFakeKms(): FakeKms {
  const calls: FakeKmsCall[] = [];
  const keys = new Map<string, string>();
  const challenges = new Map<string, string>();
  let rpId = "aastar.io";
  let failComplete = false;
  let residentKey: ResidentKey | undefined = "required";
  let nextCompleteReply: { body: unknown; status: number } | undefined;
  let nextRedirect: { location: string; status: number } | undefined;

  const fetchImpl: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const segment = url.pathname.split("/").filter((part) => part.length > 0).at(-1) ?? "";
    const headers = headersToRecord(request.headers);
    const text = await request.text();
    let body: unknown = null;
    let invalidJson = false;
    if (text.length > 0) {
      try {
        body = parseJson(text);
      } catch {
        body = text;
        invalidJson = true;
      }
    }
    calls.push({ path: url.pathname, headers, body });

    if (nextRedirect !== undefined) {
      const pending = nextRedirect;
      nextRedirect = undefined;
      return redirect(pending.status, pending.location);
    }
    if (invalidJson) {
      return json(400, { error: "invalid json" });
    }
    if (request.method !== "POST") {
      return json(405, { error: "method not allowed" });
    }
    if (segment === "BeginRegistration") {
      return json(200, beginRegistration(body, rpId, residentKey, challenges));
    }
    if (segment === "CompleteRegistration") {
      if (nextCompleteReply !== undefined) {
        const pending = nextCompleteReply;
        nextCompleteReply = undefined;
        return json(pending.status, pending.body);
      }
      if (failComplete) {
        failComplete = false;
        return json(500, { error: "complete failed" });
      }
      return completeRegistration(body, challenges, keys);
    }
    return json(404, { error: "not found" });
  };

  return {
    fetch: fetchImpl,
    calls,
    keys,
    failNextComplete() {
      failComplete = true;
    },
    setRpId(next) {
      rpId = next;
    },
    setNextCompleteReply(body, status) {
      nextCompleteReply = { body, status: status ?? 200 };
    },
    redirectNext(location, status) {
      nextRedirect = { location, status: status ?? 307 };
    },
    setResidentKey(value) {
      residentKey = value;
    },
  };
}

function beginRegistration(
  body: unknown,
  rpId: string,
  residentKey: ResidentKey | undefined,
  challenges: Map<string, string>,
): { ChallengeId: string; Options: PublicKeyCredentialCreationOptionsJSON } {
  const record = asRecord(body);
  const userName = readString(record, "UserName") ?? "user";
  const displayName = readString(record, "UserDisplayName") ?? userName;
  const challenge = base64url(randomBytes(32));
  const challengeId = base64url(randomBytes(16));
  challenges.set(challengeId, challenge);
  const authenticatorSelection: AuthenticatorSelectionCriteria = { userVerification: "required" };
  if (residentKey !== undefined) {
    authenticatorSelection.residentKey = residentKey;
  }
  return {
    ChallengeId: challengeId,
    Options: {
      rp: { id: rpId, name: "AirAccount" },
      user: {
        id: base64url(randomBytes(16)),
        name: userName,
        displayName,
      },
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      timeout: 60000,
      attestation: "none",
      authenticatorSelection,
    },
  };
}

function completeRegistration(
  body: unknown,
  challenges: Map<string, string>,
  keys: Map<string, string>,
): Response {
  const record = asRecord(body);
  const challengeId = readString(record, "ChallengeId");
  const issued = challengeId === undefined ? undefined : challenges.get(challengeId);
  if (challengeId === undefined || issued === undefined) {
    return json(400, { error: "unknown challenge" });
  }
  const presented = readPresentedChallenge(record.Credential);
  if (presented !== undefined && presented !== issued) {
    return json(400, { error: "challenge mismatch" });
  }
  const credentialId = readCredentialId(record.Credential);
  if (credentialId === undefined) {
    return json(400, { error: "invalid credential" });
  }
  challenges.delete(challengeId);
  const keyId = `key-${base64url(randomBytes(8))}`;
  keys.set(keyId, credentialId);
  return json(200, { KeyId: keyId, CredentialId: credentialId, Status: "ACTIVE" });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

function readString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === "string" ? value : undefined;
}

/** clientDataJSON 不存在时返回 undefined（沿用旧调用，不校验）；存在但解不出 challenge 时返回空串，从而与签发值不匹配。 */
function readPresentedChallenge(credential: unknown): string | undefined {
  if (!isRecord(credential) || !isRecord(credential.response)) {
    return undefined;
  }
  const encoded = credential.response.clientDataJSON;
  if (typeof encoded !== "string") {
    return undefined;
  }
  try {
    const parsed = parseJson(Buffer.from(encoded, "base64url").toString("utf8"));
    if (isRecord(parsed) && typeof parsed.challenge === "string") {
      return parsed.challenge;
    }
  } catch {
    return "";
  }
  return "";
}

function readCredentialId(value: unknown): string | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const id = value.id;
  return typeof id === "string" ? id : undefined;
}

function headersToRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function redirect(status: number, location: string): Response {
  return new Response(null, {
    status,
    headers: { location },
  });
}

function parseJson(text: string): unknown {
  return JSON.parse(text) as unknown;
}

function base64url(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}
