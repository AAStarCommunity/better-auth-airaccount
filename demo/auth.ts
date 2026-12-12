import { betterAuth } from "better-auth";
import { memoryAdapter, type MemoryDB } from "better-auth/adapters/memory";
import { airAccount } from "../src/index.js";
import { createFakeKms } from "../test/fake-kms.js";

// 本地演示专用：全部数据在内存里，KMS 是假的，不会产生任何真实链上账户。
const db: MemoryDB = {
  user: [],
  session: [],
  account: [],
  verification: [],
  airAccountPasskey: [],
};

const fakeKms = createFakeKms();
// 假 KMS 默认签发 rpId "aastar.io" 的 options，本地演示用 localhost
fakeKms.setRpId("localhost");

export const auth = betterAuth({
  baseURL: "http://localhost:5199",
  // 仅用于本地演示的固定字符串，请勿用于任何真实环境
  secret: "demo-only-secret-not-for-production-32",
  database: memoryAdapter(db),
  emailAndPassword: { enabled: true },
  plugins: [
    airAccount({
      rpId: "localhost",
      origins: ["http://localhost:5199"],
      kms: { endpoint: "https://kms.fake", fetch: fakeKms.fetch },
    }),
  ],
});
