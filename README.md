# 私语档案 / Private Archive

[English](#english) · [中文](#私语档案)

**私语档案**是一个部署在 Cloudflare Pages Functions 与 D1 上的私密卡片/留言板。卡片正文在浏览器中使用 AES-GCM 加密；服务端和数据库只保存密文及必要的密钥包装材料，不能直接读取正文。

> 本项目不是端到端加密即时通信工具，也不替代密码管理器。请在创建后立即、安全地保存访问编号、查询密码和编辑密码。

## 功能

| 功能 | 说明 |
|---|---|
| 私密卡片 | 浏览器端 AES-GCM 加密正文，D1 不保存明文正文。 |
| 查询访问 | 通过访问编号和查询密码打开独立地址 `/{CARD-ID}/`。 |
| 查看限制 | 可设置最大查看次数、即时/定时生效、自毁期限。 |
| 查询防护 | 新建或重建后的卡片使用六位数字查询密码；每张卡片每日最多 99 次查询，连续第 3 次失败提示，第 9 次失败锁定至 UTC 当日结束。 |
| 编辑凭证 | 每张卡片有独立编辑密码，用于修改正文和生命周期或永久删除。 |
| 按需重置编辑凭证 | 可选填写自己的编辑凭证接收邮箱；填写后，系统仅在主动重置时发送新编辑密码。留空则不发送邮件也不能邮件重置。 |
| 邮件配额 | Resend 发信在 D1 中共享严格的每日 30 封（UTC）上限。 |
| 后台管理 | `/admin` 使用独立的 `ADMIN_PASSWORD` 管理元数据与生命周期，不显示正文或密码。 |
| 安全审计 | `/admin` 可查看查阅、编辑凭证、按需重置与后台操作的最小化审计记录，默认保留 90 天。 |

## 安全模型

每张卡片在浏览器生成随机 AES-GCM 数据密钥。正文仅以此数据密钥加密；查询密码和编辑密码各自经 PBKDF2-SHA-256（210,000 次）派生包装密钥，用于分别包装同一数据密钥。

| 数据 | 浏览器 | D1 / Pages Functions | 邮件 |
|---|---|---|---|
| 正文 | 加密、解密 | 仅保存密文 | 从不发送 |
| 查询密码 | 仅用于本地派生证明和解密 | 仅接收派生证明 | 从不发送 |
| 编辑密码 | 创建/重置时生成 | 不持久化；仅重置投递时短暂处理 | 仅在主动重置时发送 |
| 数据密钥 | 仅浏览器使用 | 仅保存两套加密包装 | 从不发送 |

查询接口以派生的 `openProof` 原子校验密码证明、启用时间、自毁状态和查看次数；只有满足条件才会核销查看次数并返回密文。编辑接口使用独立的 `editProof`。这两种凭证不能互相替代。

### 查询频率与密码保护

新建卡片及通过编辑凭证重建查询密码后的卡片，查询密码必须为**六位数字**。每张卡片的凭证校验请求按 UTC 自然日独立计数：每日最多 99 次；连续第 3 次输入错误时提示“已3次连续输错查询密码，请确认查询密码是六位数字。”；连续第 9 次失败后，该卡片在当日不再返回密文并提示“已9次连续输错查询密码，当日查询次数已用完。”。任一次成功打开会清零当天的连续失败计数。

该计数由**所有校验凭证的接口共享**（查阅、编辑凭证验证/保存/删除、按需编辑凭证重置、查询诊断），任一接口的失败都会计入同一计数，避免通过其他接口绕过锁定。全局授权密码与后台管理密码另有每 IP 尝试限制（授权 20 次/15 分钟，后台 10 次/15 分钟），只保存 IP 的 SHA-256 哈希，不保存明文 IP。全局授权密码在 D1 中以 PBKDF2-SHA-256（1,000 次）存储；旧的单次 SHA-256 记录与旧的 210,000 次记录会在首次成功验证时自动升级为 1,000 次格式，无需手动迁移。主页不再提供未鉴权的档案列表：卡片只能凭访问编号逐张查阅，首页计数仅统计本次会话中创建或打开的卡片。

该安全计数只保存卡片编号、UTC 日期、次数、锁定状态和更新时间，不保存正文、查询密码、proof、邮箱或 IP。已有旧卡片保留其原有查询格式；可在编辑管理区使用“重建查询密码”将其升级为六位数字。

### 安全审计日志

安全审计日志只记录**时间、事件类型、成功或失败、卡片编号**以及受白名单约束的最小上下文（例如失败原因、批量操作类型和影响数量）。它覆盖查阅、编辑凭证验证/保存/删除、按需编辑凭证重置与后台读取/批量操作；`/admin` 审计查看同样必须通过独立的 `ADMIN_PASSWORD`。

日志**绝不记录**正文、查询密码、编辑密码、`openProof`、`editProof`、邮箱、IP 地址、数据密钥或密钥包装材料。读取审计日志时会清理超过 **90 天**的事件；审计写入采用尽力而为模式，不会改变原有卡片访问或编辑操作的业务结果。

### 按需编辑凭证重置

新建卡片**不会自动发邮件**。创建时可选填写自己的编辑凭证接收邮箱。填写邮箱后，如忘记编辑密码，可在首页的“03 · 管理凭证”中输入访问编号和查询密码：

1. 浏览器从查询密码派生访问证明，并获取已加密的卡片材料；此过程不消耗查看次数。
2. 浏览器用查询密码解封数据密钥，生成新的编辑密码，并在浏览器中重新包装编辑密钥。
3. 服务端只验证访问证明并写入新的编辑包装与编辑证明。
4. 仅在此时向锁定邮箱发送新编辑密码；邮件只包含网站首页、访问编号和编辑密码。
5. 若邮件服务未配置、达到日配额或发送失败，服务端会回滚旧编辑包装，旧编辑密码保持有效。

如果创建时未填写邮箱，系统会提示“此卡片未设置编辑凭证的接收邮箱”，不会发送邮件、消耗邮件额度或改写编辑凭证；请使用创建时一次性显示的编辑密码。系统不能“补发历史编辑密码”，也不保存能让服务端解封数据密钥的恢复后门。

## 快速开始

### 依赖

- Node.js 22+
- pnpm
- Cloudflare 账户（Pages + D1）

```bash
pnpm install
pnpm dev
```

常用检查命令：

```bash
pnpm check
pnpm build:pages
pnpm exec wrangler pages functions build functions --outfile /tmp/private-archive-functions.js
```

开发环境可以使用本地回退；生产构建默认使用同源 Pages Functions 与 D1，不应把生产卡片只留在浏览器 localStorage。

## Cloudflare 部署

### 1. 创建 D1 数据库并绑定

在 Cloudflare 创建 D1 数据库并在 Pages 项目中将其绑定为 `DB`。然后按顺序执行：

```sql
-- migrations/0001_private_archive.sql
-- migrations/0002_daily_email_usage.sql
-- migrations/0003_security_audit_log.sql
-- migrations/0004_daily_card_access_limits.sql
```

第二个迁移建立全站邮件日配额表，第三个迁移建立最小化安全审计表，第四个迁移建立每卡每日查询与连续错误计数表。不要把 SQL 注释或终端提示一并粘贴进 D1 控制台。

### 2. 设置 Pages Variables and Secrets

在 **Workers & Pages → 项目 → Settings → Variables and Secrets** 中设置 Production 环境变量。不要将密钥提交到 Git、`wrangler.toml` 或前端变量。

| 名称 | 类型 | 用途 |
|---|---|---|
| `AUTHORIZATION_PEPPER` | Secret | 全局创建授权密码的哈希 pepper；使用至少 32 个随机字符。 |
| `INITIAL_AUTHORIZATION_PASSWORD` | Secret | 首次初始化全局创建授权密码。初始化后可通过应用流程更新。 |
| `ADMIN_PASSWORD` | Secret | `/admin` 的独立后台管理密码，不复用全局创建授权密码。 |
| `RESEND_API_KEY` | Secret | Resend 交易邮件发送密钥。 |
| `MAIL_FROM` | Variable 或 Secret | 已在 Resend 验证的发件人，例如 `私语档案 <notice@your-domain.example>`。 |

### 3. 配置 Resend（可选但按需重置需要）

1. 在 Resend 添加并验证发件域名。
2. 创建仅用于发送交易邮件的 API key。
3. 将 `RESEND_API_KEY` 与 `MAIL_FROM` 写入 Pages 的 Production 环境。
4. 重新部署后，用测试卡执行一次“重置并发送编辑密码”。

Resend 发送尝试由 D1 原子计数，默认每个 UTC 日最多 30 封。超过配额时，页面显示“今日邮件额度已用完，明日请早”；卡片创建和密文保存不受影响。

## 使用说明

### 创建卡片

填写收件人、锁定邮箱、正文、查询密码、查看次数、生命周期和全局授权密码。创建成功后页面会一次性显示：访问编号、独立访问地址、查询密码和编辑密码，并提供“一键复制全部”。请立即保存；刷新或离开页面后系统无法再次显示创建时的密码。

### 查阅卡片

访问独立地址，或在首页输入访问编号和查询密码。查询密码才用于打开独立卡片地址；编辑密码不能用于查阅正文。

### 编辑与删除

在首页“03 · 管理凭证”输入访问编号和编辑密码。验证后可以修改正文、查看次数、生效方式、自毁时间，或永久删除密文。删除不可恢复。

## 运维与验证清单

部署后至少验证以下项目：

- [ ] 新建卡片后页面展示并可复制四项凭证，且**没有**自动邮件。
- [ ] 独立地址仅接受查询密码，正确密码可解密，错误密码不泄露额外状态。
- [ ] 编辑密码只能进入管理区，不能打开独立卡片。
- [ ] 用“访问编号 + 查询密码”执行按需重置后，新邮件送达，旧编辑密码失效。
- [ ] 连续邮件发送达到 30 封后，第 31 次显示配额提示且不更改编辑凭证。
- [ ] `/admin` 只接受 `ADMIN_PASSWORD`，不接受全局创建授权密码。
- [ ] 在生产 D1 执行 `0003_security_audit_log.sql` 后，确认 `/admin` 可筛选和分页查看日志，且响应不含正文、密码、proof、邮箱或 IP。
- [ ] 在生产 D1 执行 `0004_daily_card_access_limits.sql` 后，验证第 3 次连续错误提示、第 9 次连续错误锁定、每日第 33 次查询拒绝与成功查询清零失败计数。

## 重要限制

1. 邮箱是编辑凭证重置的投递渠道，不是正文解密渠道。
2. 丢失查询密码且没有已保存的编辑密码时，系统无法在不削弱端到端加密模型的前提下恢复正文或编辑控制权。
3. 密文、密钥包装和元数据仍会占用 D1 存储；应关注 D1 的读取/写入指标和存储用量。D1 免费额度与限制以 Cloudflare 官方文档为准。[1] [2]

## 参考资料

[1] [Cloudflare D1 Pricing](https://developers.cloudflare.com/d1/platform/pricing/)  
[2] [Cloudflare D1 Limits](https://developers.cloudflare.com/d1/platform/limits/)  
[3] [Resend Send Email API](https://resend.com/docs/api-reference/emails/send-email)

---

<img width="1060" height="1894" alt="image" src="https://github.com/user-attachments/assets/6d61d03a-f896-469c-98a8-a04693fc41ef" />


<a id="english"></a>

# Private Archive

[中文](#私语档案) · [English](#english)

**Private Archive** is a private-card and message board built with Cloudflare Pages Functions and D1. Card bodies are encrypted in the browser with AES-GCM. The server and database store ciphertext and the minimum required key-wrapping material only; they cannot directly read card bodies.

> This project is not an end-to-end encrypted messenger and is not a replacement for a password manager. Securely save the card ID, access password, and edit password immediately after creation.

## Features

| Feature | Description |
|---|---|
| Private cards | Browser-side AES-GCM encryption; D1 never stores message plaintext. |
| Protected viewing | Open `/{CARD-ID}/` with a card ID and access password. |
| Lifecycle controls | Configure view limits, immediate/scheduled activation, and self-destruction. |
| Query protection | New or rebuilt cards use six-digit access passwords; each card allows 99 access attempts per UTC day, warns at the 3rd consecutive failure, and locks after the 9th. |
| Separate edit credential | Each card has an edit password for content/lifecycle changes and permanent deletion. |
| On-demand edit reset | An edit-credential email is optional. When provided, a card ID and access password can create and send a new edit password; when left blank, email recovery is unavailable. |
| Email quota | Resend delivery shares a strict 30-message-per-UTC-day D1 quota. |
| Admin page | `/admin` uses a dedicated `ADMIN_PASSWORD` for metadata and lifecycle administration; it never exposes card bodies or credentials. |
| Security audit | `/admin` can review minimal audit records for access, edit credentials, resets, and admin actions; records are retained for 90 days by default. |

## Security model

The browser generates a random AES-GCM data key for every card. The body is encrypted with that key. The access password and edit password independently derive PBKDF2-SHA-256 wrapping keys (210,000 iterations) that wrap the same data key.

| Data | Browser | D1 / Pages Functions | Email |
|---|---|---|---|
| Card body | Encrypts/decrypts | Stores ciphertext only | Never sent |
| Access password | Derives local proof and unwraps locally | Receives derived proof only | Never sent |
| Edit password | Generated at creation/reset | Never persisted; transient only for reset delivery | Sent only after an on-demand reset |
| Data key | Used locally only | Stores encrypted wrappers only | Never sent |

The view endpoint atomically verifies `openProof`, activation, expiration, and remaining views before it increments the counter and returns ciphertext. Editing uses a separate `editProof`; the credentials are not interchangeable.

### Query-rate and password protection

New cards and cards whose access password is rebuilt through the edit flow require a **six-digit** access password. Per card, credential-check requests are counted independently by UTC day: a card allows up to 99 attempts per day, shows a dedicated prompt after the 3rd consecutive failed password check, and stops returning ciphertext after the 9th consecutive failure until the next UTC day. Any successful opening clears that day’s consecutive-failure counter.

The counter is **shared by every endpoint that verifies a credential** (open, edit verify/save/delete, on-demand edit reset, access diagnostics), so a failure on any of them counts toward the same lockout. The global authorization password and the admin password have separate per-IP attempt limits (20 and 10 per 15 minutes); only SHA-256 hashes of IPs are stored, never plaintext IPs. The authorization password is stored in D1 as PBKDF2-SHA-256 (1,000 iterations); a legacy single-SHA-256 record and a legacy 210,000-iteration record are transparently upgraded to the 1,000-iteration format on first successful verification. There is no unauthenticated archive list: cards can only be opened by ID, and the home page counts only cards created or opened in the current session.

The security counter stores only card ID, UTC date, counters, lock state, and updated time. It never stores bodies, access passwords, proofs, emails, or IP addresses. Existing legacy cards retain their prior access-password format until the holder uses the edit flow to rebuild one as six digits.

### Security audit log

The audit log stores only the **timestamp, event type, outcome, card ID**, and allowlisted minimal context such as a failure reason, batch action, or affected count. It covers viewing, edit verification/save/delete, on-demand edit resets, and admin reads/batch actions. Viewing it in `/admin` requires the same dedicated `ADMIN_PASSWORD` protection.

It **never stores** card bodies, access passwords, edit passwords, `openProof`, `editProof`, email addresses, IP addresses, data keys, or key-wrapping material. Reads prune events older than **90 days**. Audit writes are best effort, so an audit failure does not alter the original card-access or editing decision.

## On-demand edit credential reset

Card creation **does not send email**. An edit-credential recipient email is optional and should be the holder’s own address. If it is provided, a forgotten edit password can be reset by entering the card ID and access password in **03 · Manage Credentials** on the home page.

1. The browser derives an access proof and retrieves encrypted card material without consuming a view.
2. The browser unwraps the data key locally, generates a new edit password, and rewraps the edit key locally.
3. The server verifies the access proof and writes the new edit wrapper/proof.
4. Only then does Resend deliver the new edit password to the locked email address. The message includes only the website home URL, card ID, and edit password.
5. If email is unconfigured, the quota is exhausted, or sending fails, the old edit material is rolled back and the old edit password remains valid.

When no recipient email was set, the system displays “此卡片未设置编辑凭证的接收邮箱”, sends no mail, consumes no mail quota, and does not alter the edit credential. The system cannot resend a historical edit password and does not retain a server-side recovery backdoor for the data key.

## Quick start

### Requirements

- Node.js 22+
- pnpm
- A Cloudflare account with Pages and D1

```bash
pnpm install
pnpm dev
```

Run checks with:

```bash
pnpm check
pnpm build:pages
pnpm exec wrangler pages functions build functions --outfile /tmp/private-archive-functions.js
```

Local fallback can be useful during development. Production builds must default to same-origin Pages Functions and D1; never leave production cards only in browser localStorage.

## Cloudflare deployment

1. Create a D1 database, bind it to the Pages project as `DB`, and run `migrations/0001_private_archive.sql`, `migrations/0002_daily_email_usage.sql`, `migrations/0003_security_audit_log.sql`, and `migrations/0004_daily_card_access_limits.sql` in order.
2. Add the following Production variables in **Workers & Pages → Project → Settings → Variables and Secrets**. Never commit secrets to Git, `wrangler.toml`, or frontend code.

| Name | Type | Purpose |
|---|---|---|
| `AUTHORIZATION_PEPPER` | Secret | Hash pepper for the global creation authorization password; use at least 32 random characters. |
| `INITIAL_AUTHORIZATION_PASSWORD` | Secret | Bootstraps the global creation authorization password. |
| `ADMIN_PASSWORD` | Secret | Dedicated `/admin` password; do not reuse the creation password. |
| `RESEND_API_KEY` | Secret | Resend transactional sending key. |
| `MAIL_FROM` | Variable or Secret | A sender verified in Resend, for example `Private Archive <notice@your-domain.example>`. |

### Optional Resend setup

Verify a sending domain in Resend, create a transactional sending API key, configure `RESEND_API_KEY` and `MAIL_FROM`, then redeploy. The app reserves email quota atomically in D1: its default is 30 attempts per UTC day. Exceeding it does not block card creation or ciphertext storage; a reset shows the Chinese quota message instead.

## Usage

Create a card to receive a one-time display of the card ID, standalone URL, access password, and edit password. Use **Copy all** to copy the four values. The edit password does not open the standalone URL; only the access password can decrypt card content.

Use the home-page management section with the card ID and edit password to modify content/lifecycle settings or permanently delete ciphertext. Use the card ID plus access password only when an on-demand edit credential reset is necessary.

## Post-deploy checks

- [ ] New cards display and copy four credentials without automatic email.
- [ ] Standalone URLs accept only the access password.
- [ ] Edit passwords work only in the management section.
- [ ] An on-demand reset delivers a new edit password and invalidates the old one.
- [ ] The 31st email attempt on a UTC day is rejected without changing edit credentials.
- [ ] `/admin` accepts only `ADMIN_PASSWORD`.
- [ ] After applying `0003_security_audit_log.sql` to production D1, `/admin` can filter and page through audit events without returning bodies, passwords, proofs, emails, or IP addresses.
- [ ] After applying `0004_daily_card_access_limits.sql`, verify the third consecutive bad query prompt, ninth-failure UTC-day lockout, 33rd-attempt daily rejection, and reset after a successful opening.

## Limitations

Email is a delivery channel for edit credential resets, not a way to decrypt a body. If both the access password and a saved edit password are lost, recovery would require weakening the end-to-end encryption model and is intentionally not supported. Monitor D1 rows read, rows written, and storage according to Cloudflare’s official documentation.[1] [2]

## References

[1] [Cloudflare D1 Pricing](https://developers.cloudflare.com/d1/platform/pricing/)  
[2] [Cloudflare D1 Limits](https://developers.cloudflare.com/d1/platform/limits/)  
[3] [Resend Send Email API](https://resend.com/docs/api-reference/emails/send-email)
