import { randomBytes } from "node:crypto";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/server";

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
  /** 已完成登记的钥匙：KeyId -> CredentialId */
  keys: Map<string, string>;
}

export function createFakeKms(): FakeKms {
  const calls: FakeKmsCall[] = [];
  const keys = new Map<string, string>();
  const challenges = new Map<string, string>();
  let rpId = "aastar.io";
  let failComplete = false;

  const fetchImpl: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const segment = url.pathname.split("/").filter((part) => part.length > 0).at(-1) ?? "";
    const headers = headersToRecord(request.headers);
    const text = await request.text();
    let body: unknown = null;
    if (text.length > 0) {
      try {
        body = parseJson(text);
      } catch {
        calls.push({ path: url.pathname, headers, body: text });
        return json(400, { error: "invalid json" });
      }
    }
    calls.push({ path: url.pathname, headers, body });

    if (request.method !== "POST") {
      return json(405, { error: "method not allowed" });
    }
    if (segment === "BeginRegistration") {
      return json(200, beginRegistration(body, rpId, challenges));
    }
    if (segment === "CompleteRegistration") {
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
  };
}

function beginRegistration(
  body: unknown,
  rpId: string,
  challenges: Map<string, string>,
): { ChallengeId: string; Options: PublicKeyCredentialCreationOptionsJSON } {
  const record = asRecord(body);
  const userName = readString(record, "UserName") ?? "user";
  const displayName = readString(record, "UserDisplayName") ?? userName;
  const challenge = base64url(randomBytes(32));
  const challengeId = base64url(randomBytes(16));
  challenges.set(challengeId, challenge);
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
      authenticatorSelection: {
        residentKey: "required",
        userVerification: "required",
      },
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
  if (challengeId === undefined || !challenges.has(challengeId)) {
    return json(400, { error: "unknown challenge" });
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

function parseJson(text: string): unknown {
  return JSON.parse(text) as unknown;
}

function base64url(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}
