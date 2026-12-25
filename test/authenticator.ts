import {
  createHash,
  createSign,
  generateKeyPairSync,
  randomBytes,
  type KeyObject,
} from "node:crypto";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";

export interface SoftCredential {
  id: string;
  rpId: string;
  userHandle: string;
  counter: number;
}

export interface SoftAuthenticator {
  /** 按 creation options 生成新凭据。origin 写进 clientDataJSON，默认 "https://cos72.aastar.io"；rpId 默认取 options.rp.id。fmt 写入 attestationObject，默认 "none"（attStmt 仍为空 map）。crossOrigin 写入 clientDataJSON，默认 false。coseKey 给出时原样写进 authData，代替默认的 ES256 公钥（测其他算法；这种凭据不能用来登录）。 */
  register(
    options: PublicKeyCredentialCreationOptionsJSON,
    opts?: { origin?: string; rpId?: string; fmt?: string; crossOrigin?: boolean; coseKey?: CoseKey },
  ): Promise<RegistrationResponseJSON>;
  /** 用已登记的凭据出断言。credentialId 不给时：options.allowCredentials 非空则取其中第一个本认证器认识的，否则取最近登记的一个（可发现凭据）。每次调用 counter 先 +1 再写入 authData。crossOrigin 写入 clientDataJSON，默认 false。userHandle 给字符串则覆盖响应字段，给 null 则省略该字段，不给则沿用注册时的 user.id。 */
  authenticate(
    options: PublicKeyCredentialRequestOptionsJSON,
    opts?: {
      origin?: string;
      rpId?: string;
      credentialId?: string;
      counter?: number;
      crossOrigin?: boolean;
      userHandle?: string | null;
    },
  ): Promise<AuthenticationResponseJSON>;
  readonly credentials: SoftCredential[];
}

/** 返回副本，只改外层 id，rawId 保持不变。 */
export function withMismatchedId<T extends { id: string; rawId: string }>(response: T, id: string): T {
  return { ...response, id };
}

const DEFAULT_ORIGIN = "https://cos72.aastar.io";
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

/** COSE_Key 的 map 项。 */
export type CoseKey = Array<[number, number | Uint8Array]>;

type Cbor = number | string | Uint8Array | Array<[Cbor, Cbor]>;

interface StoredCredential {
  credential: SoftCredential;
  privateKey: KeyObject;
}

export function createSoftAuthenticator(): SoftAuthenticator {
  const stored: StoredCredential[] = [];
  const credentials: SoftCredential[] = [];

  return {
    credentials,
    async register(options, opts) {
      const rpId = opts?.rpId ?? options.rp.id;
      if (rpId === undefined || rpId.length === 0) {
        throw new Error("rpId is required");
      }
      const origin = opts?.origin ?? DEFAULT_ORIGIN;
      const fmt = opts?.fmt ?? "none";
      const crossOrigin = opts?.crossOrigin ?? false;
      const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
      const jwk = publicKey.export({ format: "jwk" });
      const x = coordinate(jwk.x, "x");
      const y = coordinate(jwk.y, "y");
      const rawId = randomBytes(16);
      const id = base64url(rawId);
      const credential: SoftCredential = {
        id,
        rpId,
        userHandle: options.user.id,
        counter: 0,
      };
      const authData = buildAuthData({
        rpId,
        flags: FLAG_UP | FLAG_UV | FLAG_AT,
        signCount: 0,
        credentialId: rawId,
        coseKey: opts?.coseKey ?? [
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, x],
          [-3, y],
        ],
      });
      const clientData = clientDataJSON("webauthn.create", options.challenge, origin, crossOrigin);
      stored.push({ credential, privateKey });
      credentials.push(credential);
      return {
        id,
        rawId: id,
        type: "public-key",
        authenticatorAttachment: "platform",
        clientExtensionResults: {},
        response: {
          clientDataJSON: base64url(clientData),
          attestationObject: base64url(attestationObject(authData, fmt)),
          transports: ["internal"],
        },
      };
    },
    async authenticate(options, opts) {
      const record = selectCredential(stored, options, opts?.credentialId);
      const rpId = opts?.rpId ?? options.rpId ?? record.credential.rpId;
      const origin = opts?.origin ?? DEFAULT_ORIGIN;
      const crossOrigin = opts?.crossOrigin ?? false;
      const signCount = opts?.counter !== undefined ? opts.counter : record.credential.counter + 1;
      assertUint32(signCount);
      record.credential.counter = signCount;
      const authData = buildAuthData({
        rpId,
        flags: FLAG_UP | FLAG_UV,
        signCount,
      });
      const clientData = clientDataJSON("webauthn.get", options.challenge, origin, crossOrigin);
      const signature = signEs256(
        record.privateKey,
        concat([authData, sha256(clientData)]),
      );
      const assertion: AuthenticationResponseJSON["response"] = {
        clientDataJSON: base64url(clientData),
        authenticatorData: base64url(authData),
        signature: base64url(signature),
      };
      if (opts?.userHandle !== null) {
        assertion.userHandle = opts?.userHandle ?? record.credential.userHandle;
      }
      return {
        id: record.credential.id,
        rawId: record.credential.id,
        type: "public-key",
        authenticatorAttachment: "platform",
        clientExtensionResults: {},
        response: assertion,
      };
    },
  };
}

function selectCredential(
  stored: readonly StoredCredential[],
  options: PublicKeyCredentialRequestOptionsJSON,
  credentialId: string | undefined,
): StoredCredential {
  if (credentialId !== undefined) {
    const found = stored.find((record) => record.credential.id === credentialId);
    if (found === undefined) {
      throw new Error(`unknown credential: ${credentialId}`);
    }
    return found;
  }
  const allow = options.allowCredentials;
  if (allow !== undefined && allow.length > 0) {
    for (const descriptor of allow) {
      const found = stored.find((record) => record.credential.id === descriptor.id);
      if (found !== undefined) {
        return found;
      }
    }
    throw new Error("none of allowCredentials is known to this authenticator");
  }
  const latest = stored.at(-1);
  if (latest === undefined) {
    throw new Error("no credentials registered");
  }
  return latest;
}

function buildAuthData(input: {
  rpId: string;
  flags: number;
  signCount: number;
  credentialId?: Uint8Array;
  coseKey?: CoseKey;
}): Uint8Array {
  const head = concat([
    sha256(utf8(input.rpId)),
    Uint8Array.of(input.flags),
    uint32be(input.signCount),
  ]);
  if (input.credentialId === undefined) {
    return head;
  }
  if (input.coseKey === undefined) {
    throw new Error("credential public key is required at registration");
  }
  return concat([
    head,
    new Uint8Array(16),
    uint16be(input.credentialId.length),
    input.credentialId,
    encodeCbor(input.coseKey),
  ]);
}

function attestationObject(authData: Uint8Array, fmt: string): Uint8Array {
  return encodeCbor([
    ["fmt", fmt],
    ["attStmt", []],
    ["authData", authData],
  ]);
}

function clientDataJSON(
  type: "webauthn.create" | "webauthn.get",
  challenge: string,
  origin: string,
  crossOrigin: boolean,
): Uint8Array {
  return utf8(JSON.stringify({ type, challenge, origin, crossOrigin }));
}

function signEs256(privateKey: KeyObject, data: Uint8Array): Uint8Array {
  const signer = createSign("SHA256");
  signer.update(data);
  signer.end();
  return new Uint8Array(signer.sign(privateKey));
}

function coordinate(value: string | undefined, name: string): Uint8Array {
  if (value === undefined) {
    throw new Error(`P-256 JWK is missing ${name}`);
  }
  const raw = Buffer.from(value, "base64url");
  if (raw.length > 32) {
    throw new Error(`P-256 ${name} is ${raw.length} bytes`);
  }
  const padded = new Uint8Array(32);
  padded.set(raw, 32 - raw.length);
  return padded;
}

function assertUint32(value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error(`signCount out of range: ${value}`);
  }
}

function sha256(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data).digest());
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function base64url(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

function uint16be(value: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value, false);
  return out;
}

function uint32be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function encodeCbor(value: Cbor): Uint8Array {
  if (typeof value === "number") {
    return encodeInt(value);
  }
  if (typeof value === "string") {
    const bytes = utf8(value);
    return concat([encodeHead(3, bytes.byteLength), bytes]);
  }
  if (value instanceof Uint8Array) {
    return concat([encodeHead(2, value.byteLength), value]);
  }
  const pairs = value.map(([key, item]) => concat([encodeCbor(key), encodeCbor(item)]));
  return concat([encodeHead(5, value.length), ...pairs]);
}

function encodeInt(value: number): Uint8Array {
  if (!Number.isInteger(value)) {
    throw new Error(`CBOR integer required, got ${value}`);
  }
  if (value >= 0) {
    return encodeHead(0, value);
  }
  return encodeHead(1, -1 - value);
}

function encodeHead(major: number, argument: number): Uint8Array {
  if (!Number.isInteger(argument) || argument < 0) {
    throw new Error("CBOR head argument must be a non-negative integer");
  }
  if (argument <= 23) {
    return Uint8Array.of((major << 5) | argument);
  }
  if (argument <= 0xff) {
    return Uint8Array.of((major << 5) | 24, argument);
  }
  if (argument <= 0xffff) {
    return Uint8Array.of((major << 5) | 25, argument >> 8, argument & 0xff);
  }
  const out = new Uint8Array(5);
  out[0] = (major << 5) | 26;
  new DataView(out.buffer).setUint32(1, argument, false);
  return out;
}
