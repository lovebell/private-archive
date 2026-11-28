/**
 * Design: 独立查阅页延续“私语档案”的暖纸张与档案苔绿，仅保留凭查询密码解密正文的单一任务。
 * Security: 页面不会展示创建、编辑、邮箱或全局授权设置；正文只在浏览器中使用 AES-GCM 解密。
 */
import { useState } from "react";
import { Archive, FileKey2, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { decryptCardContent, isSixDigitAccessPassword, makeCredentialProof, type EncryptedCardPayload } from "@/lib/cardCrypto";
import { ArchiveApiError, archiveApi, type RemoteCard, useRemoteArchive } from "@/lib/archiveApi";
import { useRoute } from "wouter";

type LocalCard = RemoteCard & { encrypted: EncryptedCardPayload };
type OpenedCard = { card: RemoteCard; content: string };

const STORAGE_KEY = "private-archive-encrypted-cards";

function readLocalCard(cardId: string) {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]") as LocalCard[];
    return stored.find((item) => item.id.toUpperCase() === cardId.toUpperCase()) || null;
  } catch {
    return null;
  }
}

function updateLocalCard(updated: LocalCard) {
  const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]") as LocalCard[];
  localStorage.setItem(STORAGE_KEY, JSON.stringify(stored.map((item) => (item.id === updated.id ? updated : item))));
}

function removeLocalCard(cardId: string) {
  const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]") as LocalCard[];
  localStorage.setItem(STORAGE_KEY, JSON.stringify(stored.filter((item) => item.id !== cardId)));
}

function accessErrorMessage(error: unknown, bootstrapLoaded: boolean) {
  if (error instanceof ArchiveApiError) {
    if (error.status === 401 || error.status === 429 || error.status === 503) return error.message;
    if (error.status === 404 && !bootstrapLoaded) return "该卡片不存在、尚未开放、已自毁或查看次数已用尽。";
    if (error.status === 404) return "查询密码不正确，或卡片刚已失效、达到查看次数上限。";
    return "查询密码不正确，或该卡片暂不可访问。";
  }
  return "查询密码不正确，或卡片密文已损坏。";
}

export default function CardAccess() {
  const [, params] = useRoute("/:cardId");
  const cardId = decodeURIComponent(params?.cardId || "").trim().toUpperCase();
  const [accessPassword, setAccessPassword] = useState("");
  const [openedCard, setOpenedCard] = useState<OpenedCard | null>(null);
  const [isOpening, setIsOpening] = useState(false);

  const openCard = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!cardId || !accessPassword.trim()) {
      toast.error("请输入查询密码。 ");
      return;
    }

    setIsOpening(true);
    let bootstrapLoaded = false;
    try {
      let card: RemoteCard;
      let encrypted: EncryptedCardPayload;

      if (useRemoteArchive) {
        const bootstrap = await archiveApi.bootstrap(cardId);
        bootstrapLoaded = true;
        if (bootstrap.card.accessPasswordFormat === "six-digit" && !isSixDigitAccessPassword(accessPassword)) {
          toast.error("查询密码必须是六位数字。");
          return;
        }
        const openProof = await makeCredentialProof(accessPassword, bootstrap.accessProofSalt);
        const remote = await archiveApi.open(cardId, openProof);
        card = remote.card;
        encrypted = remote.encrypted;
      } else {
        const localCard = readLocalCard(cardId);
        if (!localCard) throw new ArchiveApiError("卡片不存在。", 404);
        if (localCard.accessPasswordFormat === "six-digit" && !isSixDigitAccessPassword(accessPassword)) {
          toast.error("查询密码必须是六位数字。");
          return;
        }
        const now = Date.now();
        if (new Date(localCard.activationAt).getTime() > now || (localCard.expiresAt && new Date(localCard.expiresAt).getTime() <= now) || localCard.viewed >= localCard.maxViews) {
          if (localCard.expiresAt && new Date(localCard.expiresAt).getTime() <= now) removeLocalCard(localCard.id);
          throw new ArchiveApiError("卡片暂不可访问。", 404);
        }
        card = { ...localCard, viewed: localCard.viewed + 1, updatedAt: new Date(now).toISOString() };
        encrypted = localCard.encrypted;
      }

      const content = await decryptCardContent(encrypted, accessPassword, "access");
      if (!useRemoteArchive) updateLocalCard({ ...card, encrypted });
      setOpenedCard({ card, content });
      setAccessPassword("");
      toast.success(`已在当前设备解密查看，剩余可查看 ${card.maxViews - card.viewed} 次。`);
    } catch (error) {
      setOpenedCard(null);
      toast.error(accessErrorMessage(error, bootstrapLoaded));
    } finally {
      setIsOpening(false);
    }
  };

  return (
    <main className="card-access-page">
      <section className="card-access-shell" aria-label="私语档案卡片查阅">
        <div className="card-access-stamp" aria-label="查阅权限印章"><span>查阅权限</span><strong>PASS / 01</strong></div>
        <div className="card-access-brand"><img src="/manus-storage/private-archive-logo_05c8bb52.png" alt="" /><span>私语档案</span></div>
        <div className="card-access-intro"><p className="eyebrow">PRIVATE MESSAGE ARCHIVE</p><h1>打开一张<br /><em>私语卡片。</em></h1><p>输入创建者提供的查询密码。正文只会在当前浏览器中解密，本页面不提供创建、编辑或管理操作。</p></div>
        <div className="card-access-index"><span>访问编号</span><strong>{cardId || "—"}</strong><small>仅解密查阅</small></div>
        <form onSubmit={openCard} className="card-access-form">
          <label><span>查询密码</span><input type="password" inputMode="numeric" value={accessPassword} onChange={(event) => setAccessPassword(event.target.value)} placeholder="输入六位数字查询密码" autoComplete="current-password" autoFocus /></label>
          <button className="ink-button" type="submit" disabled={isOpening}><FileKey2 size={17} /> {isOpening ? "正在验证" : "解密并查看"}</button>
        </form>
        <p className="card-access-assurance"><ShieldCheck size={15} /> 查看次数在成功打开时核销；此地址不展示档案明细。</p>

        {openedCard && <article className="card-access-note" aria-live="polite"><div className="opened-meta"><span>已在本机解密</span><span>{openedCard.card.maxViews - openedCard.card.viewed} 次剩余</span></div><p className="note-recipient">致 {openedCard.card.recipient}</p><p className="note-content">{openedCard.content}</p><p className="note-sender">— {openedCard.card.name}</p></article>}
        <footer><Archive size={14} /> 密文卡片 · 仅限凭证查阅</footer>
      </section>
    </main>
  );
}
