# Cos72 社区站（演示）

这是一个可部署到 Cloudflare Workers 的中文社区站，演示地址为 https://cos72.aastar.io 。社区站用自己的 Better Auth 和 D1 管理用户与会话。点击「用 AirAccount 登录」后，浏览器跳到 https://passport.aastar.io 完成认证和授权，再回到社区站。「退出」只结束本站会话。

## 本地运行

使用 Node.js 24 和 pnpm 10。示例是独立项目，有自己的锁文件。首次在仓库中运行时，先在根目录安装依赖，供 TypeScript 解析 `src/provider.ts` 引用的类型。

```sh
pnpm install
cd examples/community-site-worker
pnpm install
pnpm db:migrate:local
```

在示例目录创建仅供本机使用的 `.dev.vars`，写入 `BETTER_AUTH_SECRET=<本地随机字符串>`。值至少 32 个字符，可用 `openssl rand -hex 32` 生成。不要提交该文件或复用线上值。

```sh
pnpm dev
```

访问 http://localhost:5299 。开发脚本将 `BETTER_AUTH_URL` 覆盖为本地地址，使用本地 D1。请用 `localhost` 打开页面，确保浏览器来源与回调一致。

完整登录需要 Passport 为相应的客户端登记 **http://localhost:5299/api/auth/callback/airaccount**。线上演示的回调不包含这个地址。如已有本地 Passport，可在该实例启用 AirAccount，并将 `AIRACCOUNT_DEMO_REDIRECT_URIS` 配成上面的本地回调，然后运行以下命令。

```sh
pnpm dev --var AIRACCOUNT_ISSUER:http://localhost:8787
```

## 部署到 Cloudflare

先确认 Cloudflare 账户可管理目标域名，并在 Passport 为公开客户端 `airaccount-demo-web` 登记完整回调 **https://cos72.aastar.io/api/auth/callback/airaccount**。授权方式为授权码 + PKCE（S256），请求 `openid` 和 `wallet`，无需客户端密钥。回调路径和域名必须完全匹配，末尾没有斜杠。

在示例目录按顺序操作。

1. 运行 `pnpm wrangler d1 create cos72-demo` 创建 D1。
2. 将返回的数据库 ID 填入 `wrangler.jsonc` 的 `d1_databases[0].database_id`，替换全零占位值，保留绑定名 `DB`。
3. 运行 `pnpm db:migrate:remote` 将迁移应用到线上 D1。
4. 运行 `pnpm wrangler secret put BETTER_AUTH_SECRET`，按提示输入独立生成的随机值，至少 32 个字符。不要写入 `wrangler.jsonc`。
5. 运行 `pnpm run deploy`。打开演示域名，依次检查登录、返回首页、钱包展示和退出。

## 复制到自己的社区

- 向 Passport 申请本站独立的客户端 ID，登记 `https://你的域名/api/auth/callback/airaccount`，将 `AIRACCOUNT_CLIENT_ID` 改成新 ID。使用同一 Passport 时保留 `AIRACCOUNT_ISSUER`。
- 在 `wrangler.jsonc` 修改 Worker 名、`routes[0].pattern`、`BETTER_AUTH_URL` 和 D1 的名称与 ID。为新站单独创建 D1 和 `BETTER_AUTH_SECRET`。修改 `src/page.ts` 中的站名和说明。
- 当前 `src/auth.ts` 从仓库的 `../../../src/provider.ts` 导入，Wrangler 会打包它。单独复制示例时，等包含该导出的版本发布后执行 `pnpm add @aastar/better-auth-airaccount`，将导入路径换成 `@aastar/better-auth-airaccount/provider`。发布前也可复制仓库的 `src/provider.ts` 到示例的 `src/` 并改为 `./provider.ts`。
- 如增加其他登录方式，请保留 `airaccount.invalid` 给占位邮箱，禁止用户注册或改绑到该域名。不要把 AirAccount 加入自动关联账户的可信提供方。

## 实现与自检

Better Auth 1.7.28 将 `genericOAuth` 注册为社交登录提供方。页面向 `/api/auth/sign-in/social` 发起 POST，拿到授权地址后只跳往配置的 Passport 来源。服务端拒绝客户端直接提交 ID token。页面使用每次响应单独生成的 CSP nonce，不加载外部资源。

页面的 `userId` 是本站用户 ID。Passport 提供匿名标识，Better Auth 在 D1 中保存账户关联、令牌和会话。钱包地址和链 ID 都设为 `input: false`，由账户创建和更新钩子从已验证的 ID token 同步。下次登录缺少相应声明时会清空旧值。钱包地址只供展示，不能作为资产归属或访问权限的凭证。

```sh
pnpm typecheck
pnpm wrangler deploy --dry-run --outdir "$(mktemp -d)"
```

`pnpm db:generate` 用 Better Auth 的 `getMigrations` 和空的内存 SQLite 重新生成并试执行 `migrations/0000_init.sql`，会覆盖初始文件。已有数据库应用过初始迁移后，后续结构变更请新增递增编号的 SQL 迁移。
