/**
 * Design: 后台采用“静默档案台账”——白纸、细灰分隔与鼠尾草状态色，强调审慎操作而非营销视觉。
 * Security: 仅展示受独立 ADMIN_PASSWORD 保护的卡片元数据与最小审计事件；正文、查询密码、编辑密码与密钥材料永不进入此页面。
 */
import { useMemo, useState } from "react";
import { ArrowLeft, CalendarCheck2, CheckSquare2, EyeOff, LoaderCircle, LockKeyhole, RefreshCw, Search, ShieldCheck, SlidersHorizontal, Square, Trash2, ScrollText } from "lucide-react";
import { toast } from "sonner";
import { ArchiveApiError, archiveApi, type AdminArchiveSummary, type RemoteCard, type SecurityAuditEvent, useRemoteArchive } from "@/lib/archiveApi";

type BulkAction = "activate" | "set-max-views" | "delete";

const initialSummary: AdminArchiveSummary = { total: 0, active: 0, scheduled: 0, exhausted: 0 };
const auditEventLabels: Record<SecurityAuditEvent["eventType"], string> = {
  "access.open": "查询访问",
  "edit.verify": "编辑凭证验证",
  "edit.save": "保存编辑",
  "edit.delete": "永久删除",
  "credential.reset_authorize": "重置授权",
  "credential.reset_delivery": "重置邮件",
  "admin.cards_read": "后台卡片读取",
  "admin.batch": "后台批量操作",
  "admin.audit_read": "审计日志读取",
  "admin.auth_failed": "后台认证失败",
};

function auditDetails(event: SecurityAuditEvent) {
  if (!event.details) return "未记录额外上下文";
  if (event.details.action) return `动作：${event.details.action}；目标 ${event.details.targetCount || 0}；影响 ${event.details.affected || 0}`;
  if (event.details.reason === "mail_disabled") return "原因：未设置编辑凭证接收邮箱";
  if (event.details.reason) return `原因：${event.details.reason}`;
  if (event.details.targetCount !== undefined) return `数量：${event.details.targetCount}`;
  return "未记录额外上下文";
}

function formatDate(value: string | null) {
  if (!value) return "无限";
  return new Intl.DateTimeFormat("zh-CN", { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(value));
}

function cardStatus(card: RemoteCard) {
  const now = Date.now();
  if (new Date(card.activationAt).getTime() > now) return "待生效";
  if (card.expiresAt && new Date(card.expiresAt).getTime() <= now) return "已自毁";
  if (card.viewed >= card.maxViews) return "次数用尽";
  return "可查阅";
}

export default function Admin() {
  const [adminPassword, setAdminPassword] = useState("");
  const [cards, setCards] = useState<RemoteCard[]>([]);
  const [summary, setSummary] = useState<AdminArchiveSummary>(initialSummary);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [maxViews, setMaxViews] = useState("3");
  const [loading, setLoading] = useState(false);
  const [working, setWorking] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [auditEvents, setAuditEvents] = useState<SecurityAuditEvent[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [auditCursor, setAuditCursor] = useState<number | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  const filteredCards = useMemo(() => {
    const keyword = filter.trim().toLowerCase();
    if (!keyword) return cards;
    return cards.filter((card) => [card.id, card.name, card.recipient, card.recipientEmail, cardStatus(card)].join(" ").toLowerCase().includes(keyword));
  }, [cards, filter]);

  const loadAudit = async (cursor?: number, append = false) => {
    if (!adminPassword) return;
    setAuditLoading(true);
    try {
      const result = await archiveApi.adminAudit({ adminPassword, eventType: auditFilter || undefined, cursor });
      setAuditEvents((current) => append ? [...current, ...result.events] : result.events);
      setAuditCursor(result.nextCursor);
    } catch (error) {
      const message = error instanceof ArchiveApiError && error.status >= 500
        ? "安全审计日志尚未就绪。请先在生产 D1 执行 migrations/0003_security_audit_log.sql，并重新部署。"
        : error instanceof ArchiveApiError ? error.message : "无法加载安全审计日志。请确认 0003 审计迁移已执行后重试。";
      toast.error(message);
    } finally {
      setAuditLoading(false);
    }
  };

  const loadCards = async () => {
    if (!adminPassword) {
      toast.error("请输入后台管理密码。");
      return;
    }
    setLoading(true);
    try {
      const result = await archiveApi.adminList(adminPassword);
      setCards(result.cards);
      setSummary(result.summary);
      setSelected(new Set());
      setAuthenticated(true);
      void loadAudit();
      toast.success(`已加载 ${result.summary.total} 张卡片的后台元数据。`);
    } catch (error) {
      toast.error(error instanceof ArchiveApiError ? error.message : "无法加载后台档案。请稍后重试。");
    } finally {
      setLoading(false);
    }
  };

  const toggleOne = (id: string) => setSelected((current) => {
    const next = new Set(current);
    next.has(id) ? next.delete(id) : next.add(id);
    return next;
  });

  const toggleVisible = () => setSelected((current) => {
    const visible = filteredCards.map((card) => card.id);
    const everyVisible = visible.length > 0 && visible.every((id) => current.has(id));
    const next = new Set(current);
    visible.forEach((id) => everyVisible ? next.delete(id) : next.add(id));
    return next;
  });

  const runBulkAction = async (action: BulkAction) => {
    if (!selected.size) {
      toast.error("请先选择至少一张卡片。");
      return;
    }
    const numericMaxViews = Number(maxViews);
    if (action === "set-max-views" && (!Number.isInteger(numericMaxViews) || numericMaxViews < 1 || numericMaxViews > 99)) {
      toast.error("查看次数必须为 1 至 99 之间的整数。");
      return;
    }
    const actionLabel = action === "activate" ? "提前生效" : action === "set-max-views" ? "调整查看次数" : "永久删除";
    if (action === "delete" && !window.confirm(`确认永久删除选中的 ${selected.size} 张卡片？该操作不可恢复。`)) return;
    setWorking(true);
    try {
      const result = await archiveApi.adminBatch({ adminPassword, ids: Array.from(selected), action, maxViews: action === "set-max-views" ? numericMaxViews : undefined });
      toast.success(`已执行“${actionLabel}”，影响 ${result.affected} 张卡片。`);
      await loadCards();
    } catch (error) {
      toast.error(error instanceof ArchiveApiError ? error.message : "批量操作未完成，请稍后重试。");
    } finally {
      setWorking(false);
    }
  };

  const allVisibleSelected = filteredCards.length > 0 && filteredCards.every((card) => selected.has(card.id));

  if (!useRemoteArchive) return <main className="admin-auth-shell"><div className="admin-auth-card admin-restricted-card"><div className="admin-slip-heading"><span>私语档案</span><small>权限记录 / 00</small></div><EyeOff size={26} /><h1>后台仅在远端档案模式可用</h1><p>本地演示数据不提供集中后台管理，以避免浏览器存储与生产档案混淆。</p><a href="/">返回私语档案</a></div></main>;

  return (
    <main className="admin-shell">
      <aside className="admin-rail">
        <a href="/" className="admin-back"><ArrowLeft size={15} /> 返回私语档案</a>
        <div className="admin-brand"><span>私语档案</span><strong>后台台账</strong></div>
        <div className="admin-rail-note"><ShieldCheck size={17} /><p>后台仅处理卡片元数据与生命周期。正文与两类密码始终不可见。</p></div>
        <div className="admin-count-stack"><span>总卡片<strong>{summary.total}</strong></span><span>可查阅<strong>{summary.active}</strong></span><span>待生效<strong>{summary.scheduled}</strong></span><span>次数用尽<strong>{summary.exhausted}</strong></span></div>
      </aside>

      <section className="admin-content">
        <header className="admin-header"><div><p className="eyebrow">受保护入口</p><h1>卡片后台管理</h1><p>使用独立后台管理密码加载后台元数据。该密码仅来自 Cloudflare Pages 的 ADMIN_PASSWORD 机密变量，并只保留在当前页面内存中。</p></div><div className="admin-privacy-mark"><EyeOff size={18} /><span>无正文 / 无密钥</span></div></header>

        {!authenticated ? <section className="admin-auth-card"><div className="admin-auth-icon"><LockKeyhole size={22} /></div><div><p className="eyebrow">后台管理密码</p><h2>验证独立的后台管理密码</h2><p>该密码不能使用全局授权码，必须先在 Cloudflare Pages 的 Variables &amp; Secrets 中设置名为 ADMIN_PASSWORD 的机密变量。验证通过后才能加载卡片元数据与安全审计日志。</p></div><label><span>后台管理密码</span><input type="password" value={adminPassword} onChange={(event) => setAdminPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") void loadCards(); }} autoComplete="current-password" /></label><button className="admin-primary" type="button" onClick={() => void loadCards()} disabled={loading}>{loading ? <LoaderCircle className="spin" size={16} /> : <LockKeyhole size={16} />} 验证并加载</button></section> : <>
          <section className="admin-toolbar"><label className="admin-search"><Search size={16} /><input value={filter} onChange={(event) => setFilter(event.target.value)} placeholder="搜索编号、收件人、邮箱或状态" /></label><button className="admin-secondary" type="button" onClick={() => void loadCards()} disabled={loading || working}>{loading ? <LoaderCircle className="spin" size={15} /> : <RefreshCw size={15} />} 刷新</button></section>
          <section className="admin-bulkbar" aria-label="批量操作"><div><span>已选择 <strong>{selected.size}</strong> 张</span><small>批量操作不会读取或修改正文、查询密码、编辑密码与密钥材料。</small></div><div className="admin-bulk-actions"><button type="button" onClick={() => void runBulkAction("activate")} disabled={working}><CalendarCheck2 size={15} /> 提前生效</button><label><span>最大查看次数</span><input type="number" min="1" max="99" value={maxViews} onChange={(event) => setMaxViews(event.target.value)} /></label><button type="button" onClick={() => void runBulkAction("set-max-views")} disabled={working}><SlidersHorizontal size={15} /> 批量调整</button><button className="admin-danger" type="button" onClick={() => void runBulkAction("delete")} disabled={working}><Trash2 size={15} /> 永久删除</button></div></section>
          <section className="admin-table-wrap"><table className="admin-table"><thead><tr><th><button type="button" className="select-all" onClick={toggleVisible} aria-label="全选当前筛选结果">{allVisibleSelected ? <CheckSquare2 size={18} /> : <Square size={18} />}</button></th><th>卡片编号</th><th>收件人 / 锁定邮箱</th><th>查看次数</th><th>状态</th><th>生效与自毁</th><th>创建时间</th></tr></thead><tbody>{filteredCards.map((card) => <tr key={card.id} className={selected.has(card.id) ? "selected" : ""}><td><button type="button" className="select-all" onClick={() => toggleOne(card.id)} aria-label={`选择 ${card.id}`}>{selected.has(card.id) ? <CheckSquare2 size={18} /> : <Square size={18} />}</button></td><td><strong>{card.id}</strong><small>{card.name}</small></td><td><span>{card.recipient}</span><small>{card.recipientEmail}</small></td><td><span>{card.viewed} / {card.maxViews}</span><small>{card.maxViews - card.viewed} 次剩余</small></td><td><span className={`admin-status ${cardStatus(card)}`}>{cardStatus(card)}</span></td><td><span>{card.activationMode === "scheduled" ? "定时" : "即时"} · {formatDate(card.activationAt)}</span><small>自毁：{formatDate(card.expiresAt)}</small></td><td><span>{formatDate(card.createdAt)}</span><small>更新：{formatDate(card.updatedAt)}</small></td></tr>)}</tbody></table>{!filteredCards.length && <div className="admin-empty">没有符合当前筛选条件的卡片。</div>}</section>
          <section className="admin-audit" aria-label="安全审计日志"><div className="admin-audit-heading"><div><p className="eyebrow">安全审计</p><h2><ScrollText size={18} /> 凭证与后台操作记录</h2><p>仅记录动作、结果、时间、卡片编号与最小操作摘要；不记录正文、密码、证明、邮箱或来源 IP。记录在后台读取时自动清理 90 天前的事件。</p></div><div className="admin-audit-controls"><select value={auditFilter} onChange={(event) => { setAuditFilter(event.target.value); setAuditCursor(null); }} aria-label="筛选审计事件"><option value="">全部事件</option>{Object.entries(auditEventLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><button className="admin-secondary" type="button" onClick={() => void loadAudit()} disabled={auditLoading}>{auditLoading ? <LoaderCircle className="spin" size={15} /> : <RefreshCw size={15} />} 刷新日志</button></div></div><div className="audit-list">{auditEvents.map((event) => <article className={`audit-event ${event.outcome}`} key={event.id}><div><strong>{auditEventLabels[event.eventType]}</strong><span>{event.outcome === "success" ? "成功" : "失败"}</span></div><p>{event.cardId ? `卡片：${event.cardId} · ` : "全局事件 · "}{auditDetails(event)}</p><time>{formatDate(event.createdAt)}</time></article>)}{!auditEvents.length && <p className="admin-empty">暂无符合筛选条件的审计记录。</p>}</div>{auditCursor && <button className="admin-load-more" type="button" onClick={() => void loadAudit(auditCursor, true)} disabled={auditLoading}>{auditLoading ? "正在加载…" : "加载更早记录"}</button>}</section>
        </>}
      </section>
    </main>
  );
}
