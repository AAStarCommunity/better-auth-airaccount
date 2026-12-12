import { createAuthClient } from "better-auth/client";

// better-auth 1.7 把 generic OAuth 注册成普通 social provider，
// 对应 1.6 的 signIn.oauth2({ providerId: "airaccount" })。
const authClient = createAuthClient({
  baseURL: "http://localhost:5299",
});

const logEl = document.getElementById("log")!;
const sessionEl = document.getElementById("session")!;

interface SessionUser {
  id: string;
  name: string;
  walletAddress?: string | null;
  chainId?: string | null;
}

function log(kind: "ok" | "err", text: string): void {
  const line = document.createElement("div");
  if (kind === "err") line.className = "err";
  line.textContent = `[${new Date().toLocaleTimeString()}] ${kind === "ok" ? "成功" : "错误"} ${text}`;
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}

function describeError(error: unknown): string {
  if (error && typeof error === "object") {
    const record = error as { code?: unknown; message?: unknown };
    const code = typeof record.code === "string" ? record.code : "";
    const message = typeof record.message === "string" ? record.message : JSON.stringify(error);
    return code ? `${code}: ${message}` : message;
  }
  return String(error);
}

function showUser(user: SessionUser | null): void {
  if (!user) {
    sessionEl.textContent = "未登录";
    return;
  }
  const wallet = user.walletAddress ? user.walletAddress : "（无）";
  const chain = user.chainId ? `\n链 ID：${user.chainId}` : "";
  sessionEl.textContent = `userId：${user.id}\n名字：${user.name}\n钱包地址：${wallet}${chain}`;
}

async function refreshSession(): Promise<void> {
  const { data, error } = await authClient.getSession();
  if (error) {
    showUser(null);
    log("err", `读取会话 → ${describeError(error)}`);
    return;
  }
  showUser((data?.user as SessionUser | undefined) ?? null);
}

document.getElementById("btn-signin")!.addEventListener("click", async () => {
  const result = await authClient.signIn.social({
    provider: "airaccount",
    callbackURL: "/",
  });
  if (result.error) {
    log("err", `用 AirAccount 登录 → ${describeError(result.error)}`);
    return;
  }
  log("ok", "正在前往 AirAccount…");
});

document.getElementById("btn-signout")!.addEventListener("click", async () => {
  const result = await authClient.signOut();
  if (result.error) log("err", `退出 → ${describeError(result.error)}`);
  else log("ok", "已退出");
  await refreshSession();
});

await refreshSession();
log("ok", "社区站已加载，baseURL = http://localhost:5299");
