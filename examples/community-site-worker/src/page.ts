interface SessionUser {
  id: string;
  name: string;
  walletAddress?: string | null;
}

function escapeHtml(value: string) {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function loginError(error: string | null) {
  if (!error) return "";
  if (error === "access_denied") return "你已取消授权，可以重新登录。";
  if (error.startsWith("state_")) return "登录请求已失效，请重新登录。";
  return "Passport 登录未完成，请重试。若问题持续，请联系站点管理员检查回调地址。";
}

export function communityPage(user: SessionUser | undefined, issuer: string, error: string | null) {
  const nonce = crypto.randomUUID();
  const passport = new URL(issuer);
  const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cos72 社区站（演示）</title>
<style nonce="${nonce}">
  * { box-sizing: border-box }
  body { margin: 0; color: #172345; background: #f4f7ff; font: 16px/1.7 system-ui, sans-serif }
  main { width: min(92%, 34rem); margin: 12vh auto; padding: clamp(22px, 6vw, 44px);
    background: white; border: 1px solid #dae3f7; border-radius: 22px; box-shadow: 0 16px 60px #2537700c }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 6px;
    background: #fff1cf; color: #834700; font-size: 13px; font-weight: 600 }
  h1 { margin: 18px 0 10px; font-size: clamp(21px, 5vw, 29px); line-height: 1.35 }
  p, dt { color: #516080; margin: 0 }
  dl { border-top: 1px solid #dae3f7; padding-top: 10px; margin: 24px 0 0 }
  dt { font-size: 14px; margin-top: 10px }
  dd { margin: 0; overflow-wrap: anywhere; font-weight: 550 }
  button { margin-top: 28px; width: 100%; padding: 12px; font: inherit; font-weight: 600;
    background: #254edb; color: white; border: 0; border-radius: 10px; cursor: pointer }
  button:hover { background: #183aad }
  button:disabled { opacity: .65; cursor: wait }
  [role=alert]:not(:empty) { color: #ac2737; margin-top: 16px; font-size: 14px }
</style>
</head>
<body>
<main data-origin="${escapeHtml(passport.origin)}">
  <span class="badge">测试环境</span>
  <h1>Cos72 社区站（演示）</h1>
  <p>这是一个<strong>演示站</strong>：只用来展示「社区网站接入 AirAccount 登录」是什么样子，不是 Cos72 的正式站点，数据随时可能清空。</p>
  <p>本站用 AirAccount 登录：登录由 ${escapeHtml(passport.host)} 完成，本站只拿到你的用户 ID（不含邮箱）和（你同意后的）钱包地址。</p>
  ${user ? `<dl>
    <dt>userId</dt><dd>${escapeHtml(user.id)}</dd>
    <dt>名字</dt><dd>${escapeHtml(user.name)}</dd>
    <dt>钱包地址</dt><dd>${escapeHtml(user.walletAddress || "未授权或未绑定")}</dd>
  </dl>` : ""}
  <button type="button" id="${user ? "logout" : "login"}">${user ? "退出" : "用 AirAccount 登录"}</button>
  <p role="alert">${loginError(error)}</p>
</main>
<script nonce="${nonce}">
  const button = document.querySelector("button");
  const feedback = document.querySelector("[role=alert]");
  const login = button.id === "login";
  button.addEventListener("click", async () => {
    button.disabled = true;
    feedback.textContent = "";
    try {
      const response = await fetch(login ? "/api/auth/sign-in/social" : "/api/auth/sign-out", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(login ? { provider: "airaccount", callbackURL: "/" } : {})
      });
      if (response.status === 429) {
        feedback.textContent = "操作过于频繁，请稍后再试。";
        return;
      }
      if (!response.ok) throw new Error();
      if (!login) return location.replace("/");
      const { url } = await response.json();
      const target = new URL(url);
      if (target.origin !== document.querySelector("main").dataset.origin) throw new Error();
      location.assign(target.href);
    } catch {
      feedback.textContent = login ? "暂时无法前往 Passport，请稍后重试。" : "退出失败，请刷新后重试。";
    } finally {
      button.disabled = false;
    }
  });
</script>
</body>
</html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
