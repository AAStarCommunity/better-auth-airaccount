// Live check against the deployed sites and the real KMS:
//   community site (cos72.aastar.io) → Passport (passport.aastar.io) → KMS (kms.aastar.io)
// with a Chrome virtual authenticator standing in for a device passkey.
//   RESEND_API_KEY=<key that sent the mail> node e2e/live.e2e.mjs
// The sign-in mail goes to Resend's test inbox delivered@resend.dev; the code
// is read back from the Resend API (the Passport stores it hashed).
import { chromium } from "playwright";

const RP = process.env.RP_URL ?? "https://cos72.aastar.io";
const PASSPORT = process.env.PASSPORT_URL ?? "https://passport.aastar.io";
const EMAIL = "delivered@resend.dev";
const KEY = process.env.RESEND_API_KEY;
if (!KEY) throw new Error("RESEND_API_KEY is required");

const assert = (ok, msg) => { if (!ok) throw new Error(`FAIL: ${msg}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function codeSentAfter(since) {
  for (let i = 0; i < 30; i++) {
    const res = await fetch("https://api.resend.com/emails?limit=10", { headers: { Authorization: `Bearer ${KEY}` } });
    const { data = [] } = await res.json();
    const mail = data.find((m) => (m.to ?? []).includes(EMAIL) && Date.parse(m.created_at) >= since - 5_000);
    if (mail) {
      const full = await (await fetch(`https://api.resend.com/emails/${mail.id}`, { headers: { Authorization: `Bearer ${KEY}` } })).json();
      const code = /\b(\d{6})\b/.exec(`${full.subject ?? ""} ${full.text ?? ""} ${full.html ?? ""}`)?.[1];
      if (code) return code;
    }
    await sleep(2_000);
  }
  throw new Error("no sign-in code found in Resend");
}

async function rpUser(page) {
  return page.evaluate(() => {
    const dds = [...document.querySelectorAll("dd")].map((d) => d.textContent);
    return dds.length ? { id: dds[0], wallet: dds.at(-1) } : null;
  });
}

async function consentIfAsked(page) {
  await page.waitForURL((u) => u.pathname === "/consent" || u.origin === RP, { timeout: 30_000 });
  if (new URL(page.url()).pathname === "/consent") {
    await page.locator('#consent button[value="allow"]').click();
    await page.waitForURL((u) => u.origin === RP, { timeout: 30_000 });
  }
  await page.waitForLoadState("networkidle");
}

async function step(name, fn) {
  process.stdout.write(`… ${name}\n`);
  await fn();
  process.stdout.write(`ok ${name}\n`);
}

const browser = await chromium.launch();
const context = await browser.newContext();
const page = await context.newPage();
const cdp = await context.newCDPSession(page);
await cdp.send("WebAuthn.enable");
const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
  options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
});

let firstUserId;
try {
  await step("1 社区站 → Passport 邮箱验证码登录 → 同意 → 回到社区站", async () => {
    await page.goto(`${RP}/`);
    assert((await rpUser(page)) === null, "already signed in");
    await page.locator("#login").click();
    await page.waitForURL((u) => u.origin === PASSPORT && u.pathname === "/sign-in", { timeout: 30_000 });
    await page.locator("#email").fill(EMAIL);
    const since = Date.now();
    await page.locator("#request-code button[type=submit]").click();
    await page.waitForFunction(() => !document.querySelector("#verify-code")?.hidden, null, { timeout: 20_000 });
    await page.locator("#code").fill(await codeSentAfter(since));
    await consentIfAsked(page);
    const user = await rpUser(page);
    assert(user?.id, "community site shows no user after sign-in");
    firstUserId = user.id;
    console.log(`   community user ${firstUserId}, wallet: ${user.wallet}`);
  });

  await step("2 Passport /airaccount 绑定 Passkey（真实 KMS）", async () => {
    await page.goto(`${PASSPORT}/airaccount`);
    await page.locator("#bind").click();
    await page.waitForFunction(() => (document.querySelector("#status")?.textContent ?? "").length > 0, null, { timeout: 60_000 });
    const status = await page.evaluate(async () => (await fetch("/api/auth/airaccount/status")).json());
    const statusText = await page.locator("#status").textContent();
    assert(Array.isArray(status.passkeys) && status.passkeys.length >= 1, `binding failed: ${statusText} ${JSON.stringify(status)}`);
    console.log(`   bound ${status.passkeys.length} passkey(s); kmsKeyId ${status.passkeys.at(-1).kmsKeyId}`);
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    assert(credentials.some((c) => c.rpId === "aastar.io" && c.isResidentCredential), "no resident credential for rpId aastar.io");
  });

  await step("3 清空 cookie → 只用 Passkey 登录 → 回到社区站，同一用户", async () => {
    await context.clearCookies();
    await page.goto(`${RP}/`);
    assert((await rpUser(page)) === null, "still signed in after clearing cookies");
    const since = Date.now();
    await page.locator("#login").click();
    await page.waitForURL((u) => u.origin === PASSPORT && u.pathname === "/sign-in", { timeout: 30_000 });
    await page.locator("#airaccount-login").click();
    await consentIfAsked(page);
    const user = await rpUser(page);
    assert(user?.id === firstUserId, `passkey sign-in mapped to ${user?.id}, expected ${firstUserId}`);
    await sleep(3_000);
    const res = await fetch("https://api.resend.com/emails?limit=5", { headers: { Authorization: `Bearer ${KEY}` } });
    const { data = [] } = await res.json();
    assert(!data.some((m) => (m.to ?? []).includes(EMAIL) && Date.parse(m.created_at) >= since - 1_000), "a sign-in mail was sent during passkey sign-in");
  });

  await step("4 退出", async () => {
    await page.locator("#logout").click();
    await page.waitForFunction(() => document.querySelector("#login"), null, { timeout: 20_000 });
  });
  console.log("live e2e passed");
} catch (error) {
  await page.screenshot({ path: "e2e/artifacts/live-failure.png", fullPage: true }).catch(() => {});
  console.error(`at ${page.url()}`);
  throw error;
} finally {
  await browser.close();
}
