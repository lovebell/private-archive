# 邮件方案核验记录

## Cloudflare agentic-inbox

- 官方仓库将其定位为自托管邮件客户端，而不是精简的交易邮件通知库。
- 它能够收发邮件，但部署需额外配置 R2、Durable Objects、Workers AI、Cloudflare Access、Email Routing 与 Email Service，并为接收域创建邮箱。
- 对“新卡片创建后发一封通知邮件”的需求而言，其 AI 收件箱、持久邮箱和访问控制能力大幅超出所需范围。

来源：<https://github.com/cloudflare/agentic-inbox>

## Cloudflare Email Service

- 官方 Workers API 可通过 `send_email` binding 调用 `env.EMAIL.send()` 发送交易邮件；可限制允许的发件人与收件人。
- 该能力需要 Cloudflare Workers 的邮件绑定和经过验证的发件域；官方文档明确指出非 Workers 场景应使用 REST API。
- 现有项目部署为 Cloudflare Pages Functions，是否可直接获得 Workers 的 `send_email` binding 需按 Pages 平台支持情况另行确认；不应假设 agentic-inbox 能直接嵌入项目。

官方入门与定价文档进一步确认，Cloudflare Email Service 支持 Workers binding、REST API 和 SMTP。其发送服务要求发件域在 Cloudflare DNS 中完成 Email Service onboarding；向任意收件人发送需要 Workers Paid，包含每月 3,000 封，之后按每千封 $0.35 计费。由于项目是 Pages Functions 而非独立 Worker，若采用 Cloudflare 原生方案，应通过 REST API 使用单独、最小权限的 Cloudflare API Token；无需部署 agentic-inbox 的 R2、Durable Objects、Workers AI、Access 与邮件收件箱。

来源：<https://developers.cloudflare.com/email-service/api/send-emails/workers-api/>、<https://developers.cloudflare.com/email-service/get-started/send-emails/>、<https://developers.cloudflare.com/email-service/platform/pricing/>

## Resend 免费额度

Resend 官方定价页和账户额度文档显示，免费账户的交易邮件为每月 3,000 封、每日 100 封。用户选择更保守的固定限制，因此所有本应用触发的 Resend 邮件必须共享 **30 封/UTC 日** 的 D1 计数上限。Resend 账户侧的收件邮件也会占用其总账户配额，但本站发送防线只可控制本站发出的邮件。

来源：<https://resend.com/pricing>、<https://resend.com/docs/knowledge-base/account-quotas-and-limits>

## D1 正文容量核验

Cloudflare D1 官方定价显示 Workers Free 包含 5 GB 总存储、每日 5,000,000 行读取和每日 100,000 行写入；行计费按行数而非单行大小。官方限制页给出 Free 单库上限 500 MB、单个字符串/BLOB/表行最大 2,000,000 字节。将正文输入上限提升到 2,000 字符远低于单行限制；对于此类小型留言板，单卡容量不是免费额度的主要压力来源，实际更需关注访问频率带来的行读取。

来源：<https://developers.cloudflare.com/d1/platform/pricing/>、<https://developers.cloudflare.com/d1/platform/limits/>
