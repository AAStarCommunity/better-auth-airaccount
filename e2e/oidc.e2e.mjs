// Browser end-to-end test across two local sites:
//   community site (demo/rp, Better Auth + genericOAuth + airAccountProvider) on localhost:5299
//   Passport (idoris-passport with AIRACCOUNT=on, wrangler dev + local D1)    on localhost:8787
// plus a loopback mail capture (sign-in codes) and a loopback fake KMS.
// Chromium runs with a CDP virtual authenticator, so the real WebAuthn code
// paths of both pages run; no real key, chain or KMS is involved.
//
//   PASSPORT_DIR=<idoris-passport checkout with AIRACCOUNT support> pnpm e2e
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const passportDir = resolve(root, process.env.PASSPORT_DIR ?? "../../iDoris-ai/idoris-passport-airaccount");
const artifacts = join(root, "e2e", "artifacts");
const PASSPORT_PORT = 8787;
const RP_PORT = 5299;
const PASSPORT = `http://localhost:${PASSPORT_PORT}`;
const RP = `http://localhost:${RP_PORT}`;
const RP_CALLBACK = `${RP}/api/auth/callback/airaccount`;
const children = [];

// --- loopback mail capture (stands in for Resend) ----------------------------
const mails = [];
const mailServer = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    if (req.method === "POST" && req.url === "/emails") {
      try { mails.push(JSON.parse(body)); } catch {}
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ id: `mail_${mails.length}` }));
    }
    res.writeHead(404); res.end();
  });
});

// --- loopback fake KMS (BeginRegistration / CompleteRegistration) ------------
const kmsChallenges = new Map();
const kmsCalls = [];
const kmsServer = createServer((req, res) => {
  const json = (status, obj) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); };
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    let parsed;
    try { parsed = JSON.parse(body); } catch { return json(400, { error: "invalid json" }); }
    kmsCalls.push({ path: req.url, origin: req.headers.origin });
    if (req.url === "/BeginRegistration") {
      const challenge = randomBytes(32).toString("base64url");
      const challengeId = randomBytes(16).toString("base64url");
      kmsChallenges.set(challengeId, challenge);
      return json(200, {
        ChallengeId: challengeId,
        Options: {
          rp: { id: "localhost", name: "AirAccount" },
          user: { id: randomBytes(16).toString("base64url"), name: parsed.UserName ?? "user", displayName: parsed.UserDisplayName ?? "user" },
          challenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          timeout: 60000,
          attestation: "none",
          authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
        },
      });
    }
    if (req.url === "/CompleteRegistration") {
      const issued = kmsChallenges.get(parsed.ChallengeId);
      if (!issued) return json(400, { error: "unknown challenge" });
      const clientData = JSON.parse(Buffer.from(parsed.Credential?.response?.clientDataJSON ?? "", "base64url").toString("utf8") || "{}");
      if (clientData.challenge !== issued) return json(400, { error: "challenge mismatch" });
      kmsChallenges.delete(parsed.ChallengeId);
      return json(200, { KeyId: `key-${randomBytes(8).toString("base64url")}`, CredentialId: parsed.Credential.id, Status: "pending" });
    }
    return json(404, { error: "not found" });
  });
});

function listen(server) {
  return new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
}

function start(name, cmd, args, opts) {
  const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], detached: true, ...opts });
  let out = "";
  child.stdout.on("data", (c) => { out += c; if (process.env.E2E_VERBOSE) process.stdout.write(`[${name}] ${c}`); });
  child.stderr.on("data", (c) => { out += c; if (process.env.E2E_VERBOSE) process.stderr.write(`[${name}] ${c}`); });
  children.push(child);
  child.output = () => out;
  return child;
}

function run(cmd, args, opts) {
  return new Promise((ok, fail) => {
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], ...opts });
    let out = "";
    child.stdout.on("data", (c) => (out += c));
    child.stderr.on("data", (c) => (out += c));
    child.on("exit", (code) => (code === 0 ? ok(out) : fail(new Error(`${cmd} ${args.join(" ")} exited ${code}\n${out}`))));
  });
}

async function waitFor(url, name, child) {
  const deadline = Date.now() + 90_000;
  for (;;) {
    try { if ((await fetch(url)).ok) return; } catch {}
    if (Date.now() > deadline) throw new Error(`${name} did not become ready in 90s\n${child.output()}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

function latestCode(email) {
  const mail = [...mails].reverse().find((m) => (m.to ?? []).includes(email));
  const match = mail && /(\d{6})/.exec(mail.text ?? "");
  return match ? match[1] : null;
}

async function emailSignIn(page, email) {
  await page.locator("#email").fill(email);
  const before = mails.length;
  await page.locator("#request-code button[type=submit]").click();
  await page.waitForFunction(() => !document.querySelector("#verify-code")?.hidden);
  const deadline = Date.now() + 10_000;
  while (mails.length === before && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
  const code = latestCode(email);
  if (!code) throw new Error(`no sign-in code mailed to ${email}`);
  // Six digits submit the form by themselves (pages.ts), like a real user typing.
  await page.locator("#code").fill(code);
}

async function consentIfAsked(page) {
  await page.waitForURL((url) => url.pathname === "/consent" || url.origin === RP, { timeout: 20_000 });
  if (new URL(page.url()).pathname === "/consent") {
    await page.locator('#consent button[value="allow"]').click();
  }
  await page.waitForURL((url) => url.origin === RP && url.pathname === "/", { timeout: 20_000 });
}

async function rpUserId(page) {
  const res = await page.request.get(`${RP}/api/auth/get-session`);
  const body = await res.json();
  return body?.user?.id ?? null;
}

async function addAuthenticator(context, page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return { cdp, authenticatorId };
}

const results = [];
async function step(name, page, fn) {
  try {
    await fn();
    results.push(`ok   ${name}`);
  } catch (error) {
    results.push(`FAIL ${name}`);
    mkdirSync(artifacts, { recursive: true });
    if (page) await page.screenshot({ path: join(artifacts, `${name.replace(/\W+/g, "_")}.png`) }).catch(() => {});
    throw error;
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

let browser;
let persistDir;
let exitCode = 0;
try {
  const mailPort = await listen(mailServer);
  const kmsPort = await listen(kmsServer);

  // Passport: fresh local D1, AIRACCOUNT=on, rpId localhost, fake KMS.
  persistDir = mkdtempSync(join(tmpdir(), "airaccount-oidc-"));
  writeFileSync(join(persistDir, "empty.vars"), "");
  // Wrangler 4.171 merges --var last. An explicit, unused --env-file also
  // skips the checkout's .dev.vars and default dotenv files altogether.
  const localArgs = ["--local", "--persist-to", persistDir, "--env-file", join(persistDir, "empty.vars")];
  const vars = [
    `BETTER_AUTH_URL:${PASSPORT}`,
    `BETTER_AUTH_SECRET:${randomBytes(32).toString("hex")}`,
    "RESEND_API_KEY:re_local_test",
    `RESEND_API_URL:http://127.0.0.1:${mailPort}/emails`,
    "MAIL_FROM:AAStar <no-reply@aastar.io>",
    "ENVIRONMENT:local",
    "AIRACCOUNT:on",
    "AIRACCOUNT_RP_ID:localhost",
    `AIRACCOUNT_KMS_URL:http://localhost:${kmsPort}`,
    `AIRACCOUNT_DEMO_REDIRECT_URIS:${RP_CALLBACK}`,
  ].flatMap((binding) => ["--var", binding]);
  const wranglerEnv = { ...process.env, CI: "1", BETTER_AUTH_TELEMETRY: "0" };
  await run("pnpm", ["wrangler", "d1", "migrations", "apply", "idoris-passport", ...localArgs], { cwd: passportDir, env: wranglerEnv });
  const passport = start("passport", "pnpm", [
    "wrangler", "dev", "--ip", "127.0.0.1", "--port", String(PASSPORT_PORT),
    "--local-upstream", `localhost:${PASSPORT_PORT}`, ...localArgs, ...vars,
  ], { cwd: passportDir, env: wranglerEnv });
  await waitFor(`${PASSPORT}/sign-in`, "Passport", passport);

  // Community site: reads Passport's discovery document at startup.
  const rp = start("rp", "pnpm", ["demo:rp"], { cwd: root, env: { ...process.env, AIRACCOUNT_ISSUER: PASSPORT, AIRACCOUNT_CLIENT_ID: "airaccount-demo-web" } });
  await waitFor(`${RP}/`, "community site", rp);

  browser = await chromium.launch();
  const context = await browser.newContext({ locale: "zh-CN" });
  const page = await context.newPage();
  const { cdp, authenticatorId } = await addAuthenticator(context, page);
  const email = `e2e-${randomBytes(4).toString("hex")}@example.test`;
  let firstUserId;
  let boundCredentialId;

  await step("1 首次：社区站 → Passport 邮箱验证码 → 同意 → 回到社区站", page, async () => {
    await page.goto(`${RP}/`);
    await page.locator("#btn-signin").click();
    await page.waitForURL((url) => url.origin === PASSPORT && url.pathname === "/sign-in", { timeout: 20_000 });
    await emailSignIn(page, email);
    await consentIfAsked(page);
    firstUserId = await rpUserId(page);
    assert(firstUserId, "community site has no session after sign-in");
  });

  await step("2 绑定：Passport /airaccount 绑定 AirAccount Passkey", page, async () => {
    await page.goto(`${PASSPORT}/airaccount`);
    await page.locator("#bind").click();
    await page.waitForFunction(() => (document.querySelector("#status")?.textContent ?? "").length > 0, null, { timeout: 15_000 });
    const status = await page.evaluate(async () => (await fetch("/api/auth/airaccount/status")).json());
    assert(Array.isArray(status.passkeys) && status.passkeys.length === 1, `expected one bound passkey, got ${JSON.stringify(status)}`);
    boundCredentialId = status.passkeys[0].credentialId;
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    assert(credentials.length === 1 && credentials[0].rpId === "localhost" && credentials[0].isResidentCredential, "no resident credential for localhost in the authenticator");
    const kmsOrigins = new Set(kmsCalls.map((c) => c.origin));
    assert(kmsOrigins.size === 1 && kmsOrigins.has(PASSPORT), `KMS saw origins ${[...kmsOrigins]}`);
  });

  await step("3 只用 Passkey：清掉两站 cookie → 社区站 → Passport 点 AirAccount → 回到社区站，同一用户", page, async () => {
    await context.clearCookies();
    await page.goto(`${RP}/`);
    assert((await rpUserId(page)) === null, "community site still signed in after clearing cookies");
    const mailsBefore = mails.length;
    await page.locator("#btn-signin").click();
    await page.waitForURL((url) => url.origin === PASSPORT && url.pathname === "/sign-in", { timeout: 20_000 });
    await page.locator("#airaccount-login").click();
    await consentIfAsked(page);
    const userId = await rpUserId(page);
    assert(userId === firstUserId, `passkey sign-in mapped to ${userId}, expected ${firstUserId}`);
    assert(mails.length === mailsBefore, "a sign-in code was mailed during passkey sign-in");
  });

  await step("4 否定：社区站页面上的脚本拿不到 Passport 会话", page, async () => {
    await context.clearCookies();
    await page.goto(`${RP}/`);
    const signIn = `${PASSPORT}/api/auth/airaccount/sign-in`;
    const crossOrigin = await page.evaluate(async (url) => {
      let response;
      try {
        response = await fetch(url, { method: "POST", credentials: "include", headers: { "Content-Type": "application/json" }, body: "{}" });
      } catch (error) {
        if (error instanceof TypeError) return "blocked";
        throw error;
      }
      if (response.status >= 500) throw new Error(`Passport options failed with ${response.status}`);
      return (await response.json())?.options ? "readable" : "no options";
    }, `${signIn}/options`);
    assert(crossOrigin === "blocked" || crossOrigin === "no options", "community script read Passport sign-in options");

    // Independently supply a real challenge to the RP. Send the response via
    // the test client so only the signed WebAuthn origin distinguishes it.
    const headers = { Origin: PASSPORT };
    const challenge = await context.request.post(`${signIn}/options`, { headers, data: {}, maxRedirects: 0 });
    assert(challenge.status() === 200, `Passport options returned ${challenge.status()}`);
    const { challengeId, options } = await challenge.json();
    assert(challengeId && options?.challenge && options.rpId === "localhost", "invalid Passport challenge");
    const assertion = await page.evaluate(async (options) => {
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
      try {
        const credential = await navigator.credentials.get({ publicKey });
        return credential.toJSON();
      } catch (error) {
        if (error.name === "SecurityError" || error.name === "NotAllowedError") return null;
        throw error;
      }
    }, options);
    if (assertion) {
      assert(assertion.id === boundCredentialId && assertion.response.userHandle && assertion.response.signature,
        "expected an assertion from the bound resident credential");
      const clientData = JSON.parse(Buffer.from(assertion.response.clientDataJSON, "base64url").toString("utf8"));
      assert(clientData.origin === RP && clientData.challenge === options.challenge, "wrong assertion origin or challenge");
      const verify = await context.request.post(`${signIn}/verify`, {
        headers, data: { challengeId, response: assertion }, maxRedirects: 0,
      });
      assert(verify.status() === 401, `expected 401 for RP assertion, got ${verify.status()}`);
    } else {
      console.log("Browser denied the RP ceremony, no assertion available for the 401 check");
    }
    const session = await context.request.get(`${PASSPORT}/api/auth/get-session`, { maxRedirects: 0 });
    assert(session.status() === 200, `Passport session query returned ${session.status()}`);
    assert((await session.json()) === null, "expected a null Passport session");
  });

  await step("5 否定：没有 Passkey 的新浏览器点 AirAccount 得到可读提示", null, async () => {
    const fresh = await browser.newContext({ locale: "zh-CN" });
    const p2 = await fresh.newPage();
    const second = await addAuthenticator(fresh, p2);
    void second;
    await p2.goto(`${RP}/`);
    await p2.locator("#btn-signin").click();
    await p2.waitForURL((url) => url.origin === PASSPORT && url.pathname === "/sign-in", { timeout: 20_000 });
    await p2.locator("#airaccount-login").click();
    await p2.waitForFunction(() => (document.querySelector("#status")?.textContent ?? "").trim().length > 0, null, { timeout: 15_000 });
    const text = (await p2.locator("#status").textContent())?.trim() ?? "";
    assert(new URL(p2.url()).origin === PASSPORT, "left Passport without a passkey");
    assert(text.length > 0 && !/undefined|\[object/i.test(text), `unreadable error text: ${text}`);
    await fresh.close();
  });
} catch (error) {
  exitCode = 1;
  console.error(error);
} finally {
  console.log(results.join("\n"));
  await browser?.close().catch(() => {});
  for (const child of children) { try { process.kill(-child.pid, "SIGTERM"); } catch {} }
  mailServer.close();
  kmsServer.close();
  if (persistDir) rmSync(persistDir, { recursive: true, force: true });
}
process.exit(exitCode);
