# Cloudflare 免费部署与客户端加密方案

当前网页以浏览器 `localStorage` 作为演示存储，已经实现了**客户端正文加密、锁定的收件人邮箱、授权后创建、即时或定时生效、自毁、限次查看、独立编辑凭证与永久删除**交互。正式上线时，浏览器负责加密和解密正文；Cloudflare Pages Functions 与 D1 只接收密文、密钥封装、最小状态元数据与权限证明，后台不应保存或显示正文。

> **便利邮件模式的边界。** 创建卡片时不发邮件。只有用户主动补发编辑密码时，系统才会向创建时锁定且不可更改的邮箱发送访问编号和编辑密码。普通电子邮件不是端对端加密通道：邮件服务、邮箱账户控制者与被转发邮件的接收者可能取得编辑凭证。正文仍可保持客户端密文保存，但便利补发模式不等同于“邮件服务无法取得凭证”的严格端对端模式。

## 推荐架构

| 层级 | Cloudflare 免费服务 | 职责 | 安全边界 |
| --- | --- | --- | --- |
| 静态前端 | Pages | 托管 React 构建产物与浏览器加密逻辑 | 仅在用户浏览器内处理正文和密码。 |
| 受控 API | Pages Functions | 创建密文、原子扣减、删除、自毁检查和按需补发 | 不接收正文；只校验状态及权限证明。[1] |
| 数据库 | D1 | 保存密文、密钥封装、证明值、状态与补发审计 | 不保存明文正文或可供后台直接阅读的内容。[2] |
| 邮件服务 | Resend 或等效邮件 API | 仅在“补发编辑密码”时发送到锁定邮箱 | 邮件凭证属于便利模式的额外风险边界。 |
| 安全配置 | Workers Secrets | 全局授权 Pepper、邮件 API Key、补发胶囊密钥 | 所有密钥均不能使用 `VITE_` 前缀。 |

> **为什么不用 KV 保存查看次数？** 查看次数必须精确扣减，应使用 D1 的条件更新；KV 更适合可接受最终一致性的缓存，不适合作为限次查看的唯一事实来源。

## 客户端加密模型

浏览器为每张卡片生成新的 AES-GCM 数据密钥。正文以该密钥加密；访问密码和编辑密码各自通过 PBKDF2 派生包装密钥，用于单独封装同一张卡片的数据密钥。D1 保存正文密文、IV、两套密钥封装和最小元数据，不保存正文。

卡片以访问密码生成 `openProof`、以编辑密码生成 `editProof`。Function 只比较证明值，并在通过后返回密文或允许状态变更。浏览器获得密文后使用本地数据密钥解密，因此后台与数据库读取者无法直接查看留言内容。

| 控制项 | 产品规则 |
| --- | --- |
| 访问编号 | `XX-2608-0001`：两位 CSPRNG 随机大写字母、两位年份、两位月份与本月四位累计序号。删除后序号不回退，新月份从 `0001` 重置。 |
| 编辑密码 | 六位随机数字，展示及输入为 `YYYY-MM-XX-XX-XX`，例如 `2026-08-12-34-56`。 |
| 收件人邮箱 | 创建时锁定，后续编辑路径不允许更改。 |
| 邮件触发 | 创建时绝不发送；只在用户主动补发编辑密码时向锁定邮箱调用邮件服务。 |
| 自毁 | `day`、`week`、`month`、`year`、`never`、`custom`；到时删除密文、封装、证明与补发胶囊。 |
| 永久删除 | 编辑证明通过后删除整条记录，不进入回收站。 |

## D1 数据模型

```sql
CREATE TABLE messages (
  id TEXT PRIMARY KEY,
  sender_name TEXT NOT NULL DEFAULT '匿名',
  recipient TEXT NOT NULL,
  recipient_email TEXT NOT NULL, -- 创建后不可更改，仅用于主动补发
  content_ciphertext TEXT NOT NULL,
  content_iv TEXT NOT NULL,
  access_salt TEXT NOT NULL,
  access_key_iv TEXT NOT NULL,
  access_key_envelope TEXT NOT NULL,
  edit_salt TEXT NOT NULL,
  edit_key_iv TEXT NOT NULL,
  edit_key_envelope TEXT NOT NULL,
  open_proof TEXT NOT NULL,
  edit_proof TEXT NOT NULL,
  max_views INTEGER NOT NULL CHECK (max_views BETWEEN 1 AND 99),
  viewed_count INTEGER NOT NULL DEFAULT 0 CHECK (viewed_count >= 0),
  activation_at TEXT NOT NULL,
  expires_at TEXT,
  self_destruct_mode TEXT NOT NULL CHECK (self_destruct_mode IN ('day','week','month','year','never','custom')),
  edit_delivery_capsule TEXT, -- 便利补发模式使用，必须加密保存
  last_edit_resend_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_messages_activation_at ON messages(activation_at);
CREATE INDEX idx_messages_expires_at ON messages(expires_at);

CREATE TABLE monthly_card_sequences (
  month_key TEXT PRIMARY KEY, -- 例如 2026-08
  last_sequence INTEGER NOT NULL CHECK (last_sequence >= 0)
);

CREATE TABLE app_settings (
  key TEXT PRIMARY KEY,
  value_salt TEXT NOT NULL,
  value_hash TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

`app_settings` 中以 `authorization_password` 为键保存全局授权密码的独立加盐散列。初始密码必须通过受控的一次性初始化步骤写入 D1；不要把初始密码写进前端源码、Vite 环境变量或仓库。`AUTHORIZATION_PEPPER` 仅保存在 Workers Secret。

创建 Function 必须在同一数据库事务内，以当前 UTC 年月为 `month_key` 原子递增 `monthly_card_sequences.last_sequence`，再生成两位 CSPRNG 随机大写字母、两位年份、两位月份和四位序号。卡片被自毁或永久删除后，月内序号**不得**回退或复用。

## API 契约

| 端点 | 请求 | 成功响应 | 核心校验 |
| --- | --- | --- | --- |
| `POST /api/messages` | 密文、IV、访问/编辑密钥封装、证明值、锁定邮箱、生效与自毁设置、授权密码 | `{ id, maxViews, activationAt, expiresAt, createdAt }` | 验证邮箱与全局授权；事务内生成 `XX-2608-0001` 编号；不发送邮件。 |
| `GET /api/messages/:id/bootstrap` | 无 | 不含正文的封装、盐、IV、生效和自毁状态 | 浏览器以密码在本地解封数据密钥并生成证明。 |
| `POST /api/messages/:id/open` | `{ openProof }` | `{ ciphertext, contentIv, remainingViews }` | 检查生效、自毁和证明，再条件更新扣减次数；仅返回密文。 |
| `POST /api/messages/:id/edit` | `{ editProof, ciphertext, contentIv, ...editableState }` | `{ updatedAt }` | 验证编辑证明；拒绝修改锁定邮箱；仅接受新密文和允许变更的状态。 |
| `POST /api/messages/:id/delete` | `{ editProof }` | `204 No Content` | 验证编辑证明后永久删除记录与补发胶囊。 |
| `POST /api/messages/:id/resend-edit-password` | 经受控验证的补发请求 | `{ sentAt }` | 仅发送给不可变 `recipient_email`；写入审计时间并限流。 |
| `POST /api/authorization/change` | `{ currentPassword, newPassword }` | `{ updatedAt }` | 验证当前全局授权密码后更新散列。 |

所有响应应带 `Cache-Control: no-store`。错误信息应保持中性，避免区分“编号不存在”和“密码错误”。生产环境应限制 `POST` 请求体大小，并在创建、解锁、编辑、删除和补发端点接入速率限制与 Turnstile 验证。

## 查看次数与销毁的原子规则

浏览器先以访问密码在本地解封数据密钥，再生成 `openProof`。Function 不需要获取访问密码或数据密钥。证明通过后，以单一条件更新扣减查看次数：

```sql
UPDATE messages
SET viewed_count = viewed_count + 1,
    updated_at = CURRENT_TIMESTAMP
WHERE id = ?1
  AND viewed_count < max_views
  AND activation_at <= CURRENT_TIMESTAMP
  AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP);
```

Function 必须检查受影响行数。若为 `0`，返回中性的不可用错误；若成功，只返回密文和 IV，正文只在浏览器解密。自毁可在每个 `bootstrap`、`open`、`edit`、列表请求中同步删除过期记录，并通过计划任务进行额外清理。

## 已实现的仓库结构

当前仓库已包含下列生产结构：`migrations/0001_private_archive.sql` 建立 D1 的密文表、月度编号表和授权设置表；`functions/api/` 实现创建、列表、引导读取、原子打开、编辑、永久删除、补发准备与授权密码更新；`client/src/lib/archiveApi.ts` 令前端仅通过同源 API 读写密文。`VITE_ARCHIVE_API_ENABLED=true` 时，前端不再把卡片写入 `localStorage`。

## 部署步骤

1. 在 Cloudflare 控制台创建 D1 数据库 `private-archive`，将数据库 UUID 写入 `wrangler.toml` 的 `database_id`，并以 `DB` 名称绑定到 Pages 项目。Pages Functions 可通过绑定访问 D1。[3]
2. 在 Pages 项目中设置构建命令为 `pnpm build:pages`，输出目录为 `dist/public`。Git 推送将自动发布静态资源和 `functions/` 目录。
3. 在 Pages 的生产与预览环境中设置 `VITE_ARCHIVE_API_ENABLED=true`；该值是前端开关，不是秘密。
4. 在 Pages Secrets 中设置高熵 `AUTHORIZATION_PEPPER`，并仅在首次部署前暂时设置 `INITIAL_AUTHORIZATION_PASSWORD`。首次成功创建卡片后，数据库会存入加盐散列；随后删除该初始密码 Secret，仅使用授权密码修改 API。不要把任何 Secret 放入 `VITE_` 变量。
5. 通过 `pnpm cf:d1:migrate:local` 验证本地迁移；在生产环境以 Wrangler 或 D1 控制台应用 `migrations/0001_private_archive.sql`。本仓库的本地测试示例位于 `.dev.vars.example`，真实 `.dev.vars` 已被 Git 忽略。
6. 配置邮件服务后，默认禁用创建时发送。仅在补发 API 通过编辑证明、命中锁定邮箱且完成限流检查时调用邮件服务。
7. 在预览部署验证错误授权不创建记录、定时卡片在开放前不可读取、错误凭证不消耗次数、并发请求不超过上限、自毁和永久删除不再保留记录，以及补发不改变邮箱。

## 免费层适配与边界

该模型适合个人和小型社群留言板。Workers 免费层提供每天 100,000 次请求；D1 免费层提供每天 500 万行读取、10 万行写入和 5 GB 总存储。[1] [2] 应为访问编号、自毁时间与月度序号维护索引，避免不必要的全表扫描。

如需恢复严格端对端模式，应移除编辑密码补发功能，改为创建时一次性显示编辑密码并通过独立可信渠道传递。邮件服务可以在便利模式下可靠通知，但不能成为严格端对端凭证传输通道。

## References

[1]: https://developers.cloudflare.com/workers/platform/pricing/ "Cloudflare Workers 定价与免费层"
[2]: https://developers.cloudflare.com/d1/platform/pricing/ "Cloudflare D1 定价与免费层"
[3]: https://developers.cloudflare.com/pages/functions/bindings/ "Cloudflare Pages Functions 绑定"
