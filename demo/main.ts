import { createAuthClient } from "better-auth/client";
import { airAccountClient } from "../src/client.ts";

const authClient = createAuthClient({
  baseURL: "http://localhost:5199",
  plugins: [airAccountClient()],
});

const logEl = document.getElementById("log")!;
const sessionEl = document.getElementById("session")!;

function log(kind: "ok" | "err", text: string): void {
  const time = new Date().toLocaleTimeString();
  const line = document.createElement("div");
  if (kind === "err") line.className = "err";
  line.textContent = `[${time}] ${kind === "ok" ? "成功" : "错误"} ${text}`;
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}

function describeError(error: unknown): string {
  if (error && typeof error === "object") {
    const e = error as { code?: unknown; message?: unknown };
    const code = typeof e.code === "string" ? e.code : "";
    const message = typeof e.message === "string" ? e.message : JSON.stringify(error);
    return code ? `${code}: ${message}` : message;
  }
  return String(error);
}

async function refreshSession(): Promise<void> {
  const { data, error } = await authClient.getSession();
  if (error) {
    sessionEl.textContent = `未登录（${describeError(error)}）`;
    return;
  }
  if (!data) {
    sessionEl.textContent = "未登录";
    return;
  }
  sessionEl.textContent = `邮箱：${data.user.email}\nuserId：${data.user.id}`;
}

function bind(id: string, fn: () => Promise<unknown>, label: string): void {
  document.getElementById(id)!.addEventListener("click", async () => {
    try {
      const result = (await fn()) as { data?: unknown; error?: unknown } | undefined;
      if (result && "error" in result && result.error) {
        log("err", `${label} → ${describeError(result.error)}`);
      } else {
        log("ok", `${label} → ${JSON.stringify(result?.data ?? result ?? null)}`);
      }
    } catch (err) {
      log("err", `${label} → ${describeError(err)}`);
    }
    await refreshSession();
  });
}

bind("btn-signup", async () => {
  const email = (document.getElementById("email") as HTMLInputElement).value;
  const password = (document.getElementById("password") as HTMLInputElement).value;
  const name = (document.getElementById("name") as HTMLInputElement).value;
  return authClient.signUp.email({ email, password, name });
}, "注册");

bind("btn-signin", async () => {
  const email = (document.getElementById("email") as HTMLInputElement).value;
  const password = (document.getElementById("password") as HTMLInputElement).value;
  return authClient.signIn.email({ email, password });
}, "登录");

bind("btn-register", () => authClient.registerAirAccount(), "绑定 AirAccount Passkey");
bind("btn-signin-passkey", () => authClient.signInWithAirAccount(), "Passkey 登录");
bind("btn-signout", async () => authClient.signOut(), "退出");

bind("btn-status", async () => {
  const res = await authClient.$fetch("/airaccount/status", { method: "GET" });
  return { data: res };
}, "查看状态");

await refreshSession();
log("ok", "页面已加载，baseURL = http://localhost:5199");
