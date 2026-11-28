/**
 * Design: 主页采用 telegra.ph 式单列留白与低干扰排版；以微弱的档案苔绿承载必要的隐私状态。
 * Security: 正文只以客户端 AES-GCM 密文保留；便利模式的编辑凭证补发将由生产邮件服务按需处理。
 */
import { useEffect, useMemo, useState } from "react";
import {
  Archive,
  CalendarClock,
  Check,
  ChevronRight,
  Clipboard,
  Clock3,
  Eye,
  FileKey2,
  Fingerprint,
  KeyRound,
  LockKeyhole,
  Mail,
  PencilLine,
  Plus,
  ShieldAlert,
  ShieldCheck,
  TimerReset,
  Trash2,
  Unlock,
} from "lucide-react";
import { toast } from "sonner";
import {
  decryptCardContent,
  encryptCardContent,
  encryptWithCardKey,
  isSixDigitAccessPassword,
  makeCredentialProof,
  makeEditPassword,
  makeProofSalt,
  onlyAccessPasswordDigits,
  rewrapCardKey,
  unlockCardKey,
  type EncryptedCardPayload,
} from "@/lib/cardCrypto";
import { ArchiveApiError, archiveApi, type MailDeliveryStatus, type RemoteCard, useRemoteArchive } from "@/lib/archiveApi";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

type ActivationMode = "immediate" | "scheduled";
type SelfDestructMode = "day" | "week" | "month" | "year" | "never" | "custom";

type MessageRecord = RemoteCard & {
  encrypted?: EncryptedCardPayload;
  accessProofSalt?: string;
  editProofSalt?: string;
};

type OpenedCard = { card: MessageRecord; content: string };
type EditSession = {
  cardId: string;
  editPassword: string;
  editProof: string;
  encrypted: EncryptedCardPayload;
  content: string;
  maxViews: string;
  activationMode: ActivationMode;
  activationAt: string;
  selfDestructMode: SelfDestructMode;
  customExpiresAt: string;
};

const STORAGE_KEY = "private-archive-encrypted-cards";
const AUTH_STORAGE_KEY = "private-archive-authorization";
const MONTHLY_SEQUENCE_STORAGE_KEY = "private-archive-monthly-card-sequences";
const MAX_CARD_CONTENT_LENGTH = 1000;

const initialDraft = {
  name: "",
  recipient: "",
  recipientEmail: "",
  content: "",
  accessPassword: "",
  authorizationPassword: "",
  maxViews: "3",
  activationMode: "immediate" as ActivationMode,
  activationAt: "",
  selfDestructMode: "never" as SelfDestructMode,
  customExpiresAt: "",
};

function makeCode() {
  const now = new Date();
  const year = String(now.getFullYear()).slice(-2);
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const monthKey = `${now.getFullYear()}-${month}`;
  const stored = localStorage.getItem(MONTHLY_SEQUENCE_STORAGE_KEY);
  let sequenceMap: Record<string, number> = {};
  try {
    sequenceMap = stored ? JSON.parse(stored) : {};
  } catch {
    localStorage.removeItem(MONTHLY_SEQUENCE_STORAGE_KEY);
  }
  const sequence = (sequenceMap[monthKey] || 0) + 1;
  sequenceMap[monthKey] = sequence;
  localStorage.setItem(MONTHLY_SEQUENCE_STORAGE_KEY, JSON.stringify(sequenceMap));
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const letters = crypto.getRandomValues(new Uint8Array(2));
  return `${alphabet[letters[0] % alphabet.length]}${alphabet[letters[1] % alphabet.length]}-${year}${month}-${String(sequence).padStart(4, "0")}`;
}

function formatDate(value: string) {
  return new Intl.DateTimeFormat("zh-CN", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(value));
}

function toInputDateTime(value: string) {
  return new Date(value).toISOString().slice(0, 16);
}

function addLifetime(base: Date, mode: Exclude<SelfDestructMode, "never" | "custom">) {
  const next = new Date(base);
  if (mode === "day") next.setDate(next.getDate() + 1);
  if (mode === "week") next.setDate(next.getDate() + 7);
  if (mode === "month") next.setMonth(next.getMonth() + 1);
  if (mode === "year") next.setFullYear(next.getFullYear() + 1);
  return next.toISOString();
}

function calculateExpiry(mode: SelfDestructMode, activationAt: string, customExpiresAt: string) {
  if (mode === "never") return null;
  if (mode === "custom") return new Date(customExpiresAt).toISOString();
  return addLifetime(new Date(activationAt), mode);
}

function mailDeliveryCopy(mail: MailDeliveryStatus) {
  if (mail.status === "sent") return `编辑凭证通知已发送至锁定邮箱（今日已使用 ${mail.sentToday}/30 封）。`;
  if (mail.status === "quota-exhausted") return "今日邮件额度已用完，明日请早。";
  if (mail.status === "unconfigured") return "邮件服务尚未配置，通知未发送。";
  if (mail.status === "failed") return "邮件通知发送失败，请以本页显示的编辑密码为准。";
  return "本次创建不发送邮件；需要时可使用查询密码申请编辑凭证重置。";
}

function isActive(card: MessageRecord, now = Date.now()) {
  return new Date(card.activationAt).getTime() <= now;
}

function isExpired(card: MessageRecord, now = Date.now()) {
  return Boolean(card.expiresAt && new Date(card.expiresAt).getTime() <= now);
}

function getStatus(card: MessageRecord, now: number) {
  if (isExpired(card, now)) return { label: "已自毁", tone: "spent" };
  if (!isActive(card, now)) return { label: "尚未生效", tone: "pending" };
  if (card.viewed >= card.maxViews) return { label: "次数已耗尽", tone: "spent" };
  return { label: "已生效", tone: "active" };
}

function isEncryptedCard(value: unknown): value is MessageRecord {
  const candidate = value as Partial<MessageRecord>;
  return Boolean(candidate?.id && candidate?.encrypted?.ciphertext && candidate?.recipientEmail !== undefined);
}

function SelfDestructControls({
  mode,
  onModeChange,
  customExpiresAt,
  onCustomExpiryChange,
  minDate,
  name,
}: {
  mode: SelfDestructMode;
  onModeChange: (value: SelfDestructMode) => void;
  customExpiresAt: string;
  onCustomExpiryChange: (value: string) => void;
  minDate: string;
  name: string;
}) {
  const options: Array<{ value: SelfDestructMode; label: string }> = [
    { value: "day", label: "一天" },
    { value: "week", label: "一周" },
    { value: "month", label: "一月" },
    { value: "year", label: "一年" },
    { value: "never", label: "无限" },
    { value: "custom", label: "指定日期" },
  ];

  return (
    <div className="lifetime-block">
      <div className="activation-heading"><span><TimerReset size={14} /> 自毁时间 <b>*</b></span><small>从卡片生效时开始计算</small></div>
      <div className="lifetime-options">
        {options.map((option) => <label className={`lifetime-choice ${mode === option.value ? "selected" : ""}`} key={option.value}>
          <input type="radio" name={name} value={option.value} checked={mode === option.value} onChange={() => onModeChange(option.value)} />
          <span>{option.label}</span>
        </label>)}
      </div>
      {mode === "custom" && <label className="activation-time"><span>自毁日期 <b>*</b></span><input type="datetime-local" min={minDate} value={customExpiresAt} onChange={(event) => onCustomExpiryChange(event.target.value)} /></label>}
    </div>
  );
}

export default function Home() {
  const [messages, setMessages] = useState<MessageRecord[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [draft, setDraft] = useState(initialDraft);
  const [accessCode, setAccessCode] = useState("");
  const [accessPassword, setAccessPassword] = useState("");
  const [openedCard, setOpenedCard] = useState<OpenedCard | null>(null);
  const [latestCredential, setLatestCredential] = useState<{ card: MessageRecord; accessPassword: string; editPassword: string; mail: MailDeliveryStatus } | null>(null);
  const [authorizationPassword, setAuthorizationPassword] = useState("");
  const [authorizationChange, setAuthorizationChange] = useState({ current: "", next: "", confirm: "" });
  const [nowTick, setNowTick] = useState(() => Date.now());
  const [editorRequest, setEditorRequest] = useState({ code: "", password: "" });
  const [editSession, setEditSession] = useState<EditSession | null>(null);
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [accessReset, setAccessReset] = useState({ password: "", confirm: "" });
  const [accessDiagnostic, setAccessDiagnostic] = useState<{ password: string; result: null | { accessProofMatches: boolean; activationReady: boolean; expired: boolean; remainingViews: number } }>({ password: "", result: null });
  const [editRecovery, setEditRecovery] = useState({ code: "", password: "", working: false, result: "" });

  useEffect(() => {
    if (useRemoteArchive) {
      // No remote archive index is fetched any more: the unauthenticated
      // list endpoint was removed (2026-11-28 security fix). Cards created
      // or opened in this session are added to the local list instead.
      setLoaded(true);
      return;
    }
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored) {
      try {
        const parsed = JSON.parse(stored) as unknown[];
        setMessages(parsed.filter(isEncryptedCard));
      } catch {
        localStorage.removeItem(STORAGE_KEY);
      }
    }
    setAuthorizationPassword(localStorage.getItem(AUTH_STORAGE_KEY) || "");
    setLoaded(true);
  }, []);

  useEffect(() => {
    if (loaded && !useRemoteArchive) localStorage.setItem(STORAGE_KEY, JSON.stringify(messages));
  }, [loaded, messages]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      const now = Date.now();
      setNowTick(now);
      if (!useRemoteArchive) {
        setMessages((current) => current.filter((card) => !isExpired(card, now)));
      }
    }, 30_000);
    return () => window.clearInterval(timer);
  }, []);

  const availableCards = useMemo(
    () => messages.filter((item) => isActive(item, nowTick) && !isExpired(item, nowTick) && item.viewed < item.maxViews).length,
    [messages, nowTick],
  );

  const updateDraft = (field: keyof typeof initialDraft, value: string) => setDraft((current) => ({ ...current, [field]: value }));

  const removeCard = (id: string, message?: string) => {
    setMessages((current) => current.filter((item) => item.id !== id));
    if (openedCard?.card.id === id) setOpenedCard(null);
    if (editSession?.cardId === id) setEditSession(null);
    if (message) toast.success(message);
  };

  const createCard = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!draft.recipient.trim() || !draft.content.trim() || !draft.accessPassword.trim() || !draft.authorizationPassword.trim()) {
      toast.error("请补充收件人、留言、查询密码和授权密码。");
      return;
    }
    if (!isSixDigitAccessPassword(draft.accessPassword)) {
      toast.error("查询密码必须是六位数字。");
      return;
    }
    if (draft.recipientEmail.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(draft.recipientEmail.trim())) {
      toast.error("编辑凭证接收邮箱仅可填写自己的有效邮箱，或留空。");
      return;
    }
    if (!useRemoteArchive) {
      // Local demo mode has no hardcoded default password any more. The
      // first card created on this device adopts its authorization password
      // as the local one; afterwards the stored password is required.
      if (authorizationPassword) {
        if (draft.authorizationPassword !== authorizationPassword) {
          toast.error("授权密码不正确，卡片没有生效或被保存。");
          return;
        }
      } else {
        setAuthorizationPassword(draft.authorizationPassword);
        localStorage.setItem(AUTH_STORAGE_KEY, draft.authorizationPassword);
      }
    }
    const maxViews = Number(draft.maxViews);
    if (!Number.isInteger(maxViews) || maxViews < 1 || maxViews > 99) {
      toast.error("查看次数请设为 1 至 99 之间的整数。");
      return;
    }
    const currentTime = Date.now();
    let activationAt = new Date(currentTime).toISOString();
    if (draft.activationMode === "scheduled") {
      const scheduledDate = new Date(draft.activationAt);
      if (!draft.activationAt || Number.isNaN(scheduledDate.getTime()) || scheduledDate.getTime() <= currentTime) {
        toast.error("定时生效时间必须晚于当前时间。");
        return;
      }
      activationAt = scheduledDate.toISOString();
    }
    if (draft.selfDestructMode === "custom") {
      const customDate = new Date(draft.customExpiresAt);
      if (!draft.customExpiresAt || Number.isNaN(customDate.getTime()) || customDate.getTime() <= new Date(activationAt).getTime()) {
        toast.error("指定自毁日期必须晚于卡片生效时间。");
        return;
      }
    }
    try {
      const editPassword = makeEditPassword();
      const encrypted = await encryptCardContent(draft.content.trim(), draft.accessPassword, editPassword);
      await Promise.all([
        decryptCardContent(encrypted, draft.accessPassword, "access"),
        decryptCardContent(encrypted, editPassword, "edit"),
      ]);
      const baseCard = {
        name: draft.name.trim() || "匿名",
        recipient: draft.recipient.trim(),
        recipientEmail: draft.recipientEmail.trim().toLowerCase(),
        maxViews,
        activationMode: draft.activationMode,
        activationAt,
        selfDestructMode: draft.selfDestructMode,
        expiresAt: calculateExpiry(draft.selfDestructMode, activationAt, draft.customExpiresAt),
        accessPasswordFormat: "six-digit" as const,
      };
      const accessProofSalt = makeProofSalt();
      const editProofSalt = makeProofSalt();
      const [accessProof, editProof] = await Promise.all([
        makeCredentialProof(draft.accessPassword, accessProofSalt),
        makeCredentialProof(editPassword, editProofSalt),
      ]);
      let mail: MailDeliveryStatus = { status: "not-requested" };
      let card: MessageRecord;
      if (useRemoteArchive) {
        card = { ...(await archiveApi.create({ ...baseCard, encrypted, accessProof, accessProofSalt, editProof, editProofSalt, authorizationPassword: draft.authorizationPassword })), encrypted, accessProofSalt, editProofSalt };
      } else {
        card = { ...baseCard, id: makeCode(), encrypted, viewed: 0, createdAt: new Date(currentTime).toISOString(), updatedAt: new Date(currentTime).toISOString() };
      }
      setNowTick(currentTime);
      setMessages((current) => [card, ...current]);
      setLatestCredential({ card, accessPassword: draft.accessPassword, editPassword, mail });
      setDraft(initialDraft);
      toast.success(useRemoteArchive ? "授权已通过。密文已封存；本次创建不发送邮件。" : "授权已通过。正文已在此设备加密封存，创建时不会发送邮件。");
    } catch (error) {
      if (!window.isSecureContext) {
        toast.error("当前页面不是安全 HTTPS 上下文，无法使用浏览器端加密。");
      } else if (!window.crypto?.subtle) {
        toast.error("当前浏览器禁用了 Web Crypto。请在常规浏览器窗口中重新打开页面。");
      } else if (error instanceof ArchiveApiError) {
        toast.error(error.status === 401 ? "全局授权密码不正确，或 Pages Secrets 尚未配置。" : error.message);
      } else {
        toast.error("浏览器已支持加密，但本次封存未完成；请刷新页面后重试。");
      }
    }
  };

  const accessCard = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const code = accessCode.trim().toUpperCase();
    if (!code) {
      setOpenedCard(null);
      toast.error("请输入访问编号。");
      return;
    }
    const currentTime = Date.now();
    try {
      let opened: MessageRecord;
      let encrypted: EncryptedCardPayload;
      if (useRemoteArchive) {
        // The remote archive index no longer exists; card metadata comes
        // from the per-card bootstrap endpoint instead.
        const bootstrap = await archiveApi.bootstrap(code);
        if (bootstrap.card.accessPasswordFormat === "six-digit" && !isSixDigitAccessPassword(accessPassword)) {
          toast.error("查询密码必须是六位数字。");
          return;
        }
        if (bootstrap.card.expiresAt && new Date(bootstrap.card.expiresAt).getTime() <= currentTime) {
          setOpenedCard(null);
          toast.error("该卡片已达到自毁时间，密文已永久删除。");
          return;
        }
        if (new Date(bootstrap.card.activationAt).getTime() > currentTime) {
          setOpenedCard(null);
          toast.error(`该卡片尚未生效，将于 ${formatDate(bootstrap.card.activationAt)} 后开放查询。`);
          return;
        }
        if (bootstrap.card.viewed >= bootstrap.card.maxViews) {
          setOpenedCard(null);
          toast.error("该卡片的预设查看次数已经用尽。");
          return;
        }
        const openProof = await makeCredentialProof(accessPassword, bootstrap.accessProofSalt);
        const remote = await archiveApi.open(code, openProof);
        opened = { ...remote.card, encrypted: remote.encrypted, accessProofSalt: bootstrap.accessProofSalt, editProofSalt: bootstrap.editProofSalt };
        encrypted = remote.encrypted;
      } else {
        const found = messages.find((item) => item.id.toUpperCase() === code);
        if (!found) {
          setOpenedCard(null);
          toast.error("未找到该访问编号，请检查后重试。");
          return;
        }
        if (found.accessPasswordFormat === "six-digit" && !isSixDigitAccessPassword(accessPassword)) {
          toast.error("查询密码必须是六位数字。");
          return;
        }
        if (isExpired(found, currentTime)) {
          removeCard(found.id, "该卡片已达到自毁时间，密文已永久删除。");
          return;
        }
        if (!isActive(found, currentTime)) {
          setOpenedCard(null);
          toast.error(`该卡片尚未生效，将于 ${formatDate(found.activationAt)} 后开放查询。`);
          return;
        }
        if (found.viewed >= found.maxViews) {
          setOpenedCard(null);
          toast.error("该卡片的预设查看次数已经用尽。");
          return;
        }
        if (!found.encrypted) throw new Error("Missing encrypted payload");
        opened = { ...found, viewed: found.viewed + 1, updatedAt: new Date(currentTime).toISOString() };
        encrypted = found.encrypted;
      }
      const content = await decryptCardContent(encrypted, accessPassword, "access");
      setMessages((current) => [opened, ...current.filter((item) => item.id !== opened.id)]);
      setOpenedCard({ card: opened, content });
      setAccessPassword("");
      toast.success(`已在当前设备解密查看，剩余可查看 ${opened.maxViews - opened.viewed} 次。`);
    } catch (error) {
      setOpenedCard(null);
      toast.error(error instanceof ArchiveApiError && (error.status === 401 || error.status === 429 || error.status === 503) ? error.message : "查询密码不正确，或卡片密文已损坏。");
    }
  };

  const unlockEditor = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const code = editorRequest.code.trim().toUpperCase();
    if (!code) {
      toast.error("请输入访问编号，无法进入编辑路径。");
      return;
    }
    try {
      let editableCard: MessageRecord;
      let encrypted: EncryptedCardPayload;
      let editProof = editorRequest.password;
      if (useRemoteArchive) {
        // The remote archive index no longer exists; card metadata comes
        // from the per-card bootstrap endpoint instead.
        const bootstrap = await archiveApi.bootstrap(code);
        if (bootstrap.card.expiresAt && new Date(bootstrap.card.expiresAt).getTime() <= Date.now()) {
          toast.error("该卡片已自毁，无法再编辑。");
          return;
        }
        editProof = await makeCredentialProof(editorRequest.password, bootstrap.editProofSalt);
        const remote = await archiveApi.editBootstrap(code, editProof);
        editableCard = { ...remote.card, encrypted: remote.encrypted, accessProofSalt: bootstrap.accessProofSalt, editProofSalt: bootstrap.editProofSalt };
        encrypted = remote.encrypted;
      } else {
        const found = messages.find((item) => item.id.toUpperCase() === code);
        if (!found) {
          toast.error("未找到该访问编号，无法进入编辑路径。");
          return;
        }
        if (isExpired(found)) {
          removeCard(found.id, "该卡片已自毁，无法再编辑。");
          return;
        }
        editableCard = found;
        if (!found.encrypted) throw new Error("Missing encrypted payload");
        encrypted = found.encrypted;
      }
      const content = await decryptCardContent(encrypted, editorRequest.password, "edit");
      setEditSession({
        cardId: editableCard.id,
        editPassword: editorRequest.password,
        editProof,
        encrypted,
        content,
        maxViews: String(editableCard.maxViews),
        activationMode: editableCard.activationMode,
        activationAt: toInputDateTime(editableCard.activationAt),
        selfDestructMode: editableCard.selfDestructMode,
        customExpiresAt: editableCard.selfDestructMode === "custom" && editableCard.expiresAt ? toInputDateTime(editableCard.expiresAt) : "",
      });
      setMessages((current) => [editableCard, ...current.filter((item) => item.id !== editableCard.id)]);
      setEditorRequest((current) => ({ ...current, password: "" }));
      setAccessReset({ password: "", confirm: "" });
      toast.success("编辑凭证已验证。锁定邮箱保持不可修改。");
    } catch {
      toast.error("编辑密码不正确，无法解锁该卡片。");
    }
  };

  const saveEdit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editSession) return;
    const found = messages.find((item) => item.id === editSession.cardId);
    if (!found) {
      setEditSession(null);
      toast.error("该卡片已不存在。");
      return;
    }
    const maxViews = Number(editSession.maxViews);
    if (!editSession.content.trim() || !Number.isInteger(maxViews) || maxViews < found.viewed || maxViews > 99) {
      toast.error(`请保留留言内容，并将查看上限设为 ${found.viewed} 至 99 之间的整数。`);
      return;
    }
    const currentTime = Date.now();
    const activationAt = editSession.activationMode === "scheduled" ? new Date(editSession.activationAt).toISOString() : new Date(currentTime).toISOString();
    if (editSession.activationMode === "scheduled" && (!editSession.activationAt || Number.isNaN(new Date(editSession.activationAt).getTime()) || new Date(editSession.activationAt).getTime() <= currentTime)) {
      toast.error("定时生效时间必须晚于当前时间。");
      return;
    }
    if (editSession.selfDestructMode === "custom" && (!editSession.customExpiresAt || new Date(editSession.customExpiresAt).getTime() <= new Date(activationAt).getTime())) {
      toast.error("指定自毁日期必须晚于卡片生效时间。");
      return;
    }
    try {
      const dataKey = await unlockCardKey(editSession.encrypted, editSession.editPassword, "edit");
      const { ciphertext, contentIv } = await encryptWithCardKey(editSession.content.trim(), dataKey);
      const updatedEncrypted: EncryptedCardPayload = { ...editSession.encrypted, ciphertext, contentIv };
      const updated: MessageRecord = {
        ...found,
        encrypted: updatedEncrypted,
        maxViews,
        activationMode: editSession.activationMode,
        activationAt,
        selfDestructMode: editSession.selfDestructMode,
        expiresAt: calculateExpiry(editSession.selfDestructMode, activationAt, editSession.customExpiresAt),
        updatedAt: new Date(currentTime).toISOString(),
      };
      const persisted: MessageRecord = useRemoteArchive
        ? { ...(await archiveApi.edit(updated.id, { editProof: editSession.editProof, encrypted: updatedEncrypted, maxViews, activationMode: editSession.activationMode, activationAt, selfDestructMode: editSession.selfDestructMode, expiresAt: updated.expiresAt })).card, encrypted: updatedEncrypted }
        : updated;
      setMessages((current) => current.map((item) => (item.id === persisted.id ? persisted : item)));
      setEditSession({ ...editSession, activationAt: toInputDateTime(activationAt) });
      toast.success(useRemoteArchive ? "卡片已重新加密并更新至档案服务；绑定邮箱没有改变。" : "卡片已在当前设备重新加密并更新；绑定邮箱没有改变。");
    } catch {
      toast.error("无法重新加密卡片，请重新验证编辑凭证后重试。");
    }
  };

  const resetAccessPassword = async () => {
    if (!editSession) return;
    if (!isSixDigitAccessPassword(accessReset.password) || accessReset.password !== accessReset.confirm) {
      toast.error("请完整输入并确认六位数字查询密码。");
      return;
    }
    const found = messages.find((item) => item.id === editSession.cardId);
    if (!found) {
      toast.error("该卡片已不存在。");
      return;
    }
    try {
      const updatedEncrypted = await encryptCardContent(editSession.content, accessReset.password, editSession.editPassword);
      const [locallyVerifiedAccess, locallyVerifiedEdit] = await Promise.all([
        decryptCardContent(updatedEncrypted, accessReset.password, "access"),
        decryptCardContent(updatedEncrypted, editSession.editPassword, "edit"),
      ]);
      if (locallyVerifiedAccess !== editSession.content || locallyVerifiedEdit !== editSession.content) throw new Error("新加密材料本地自检失败");
      const accessProofSalt = makeProofSalt();
      const accessProof = await makeCredentialProof(accessReset.password, accessProofSalt);
      const persisted: MessageRecord = useRemoteArchive
        ? { ...(await archiveApi.edit(found.id, { editProof: editSession.editProof, encrypted: updatedEncrypted, accessProof, accessProofSalt, accessPasswordFormat: "six-digit", maxViews: found.maxViews, activationMode: found.activationMode, activationAt: found.activationAt, selfDestructMode: found.selfDestructMode, expiresAt: found.expiresAt })).card, encrypted: updatedEncrypted }
        : { ...found, encrypted: updatedEncrypted, accessPasswordFormat: "six-digit" as const };
      const verifiedEncrypted = useRemoteArchive
        ? (await archiveApi.editBootstrap(found.id, editSession.editProof)).encrypted
        : updatedEncrypted;
      const [remotelyVerifiedAccess, remotelyVerifiedEdit] = await Promise.all([
        decryptCardContent(verifiedEncrypted, accessReset.password, "access"),
        decryptCardContent(verifiedEncrypted, editSession.editPassword, "edit"),
      ]);
      if (remotelyVerifiedAccess !== editSession.content || remotelyVerifiedEdit !== editSession.content) throw new Error("新加密材料回读自检失败");
      const proofCheck = useRemoteArchive
        ? await archiveApi.accessDiagnostics(found.id, { editProof: editSession.editProof, accessProof })
        : null;
      if (proofCheck && !proofCheck.accessProofMatches) throw new Error("新查询密码证明未写回档案服务");
      setMessages((current) => current.map((item) => (item.id === persisted.id ? persisted : item)));
      setEditSession((current) => current ? { ...current, encrypted: verifiedEncrypted } : current);
      setAccessReset({ password: "", confirm: "" });
      if (proofCheck) setAccessDiagnostic({ password: "", result: proofCheck });
      toast.success("查询密码已重建，并完成密文双链与服务端密码证明回读验证。请使用新密码通过独立地址查阅卡片。");
    } catch {
      toast.error("无法重置查询密码，请重新验证编辑凭证后重试。");
    }
  };

  const diagnoseAccessPassword = async () => {
    if (!editSession || !accessDiagnostic.password) {
      toast.error("请输入要诊断的查询密码。");
      return;
    }
    const diagnosticCard = messages.find((item) => item.id === editSession.cardId);
    if (diagnosticCard?.accessPasswordFormat === "six-digit" && !isSixDigitAccessPassword(accessDiagnostic.password)) {
      toast.error("查询密码必须是六位数字。");
      return;
    }
    if (!useRemoteArchive) {
      toast.error("仅远端档案模式支持此诊断。");
      return;
    }
    try {
      const bootstrap = await archiveApi.bootstrap(editSession.cardId);
      const accessProof = await makeCredentialProof(accessDiagnostic.password, bootstrap.accessProofSalt);
      const result = await archiveApi.accessDiagnostics(editSession.cardId, { editProof: editSession.editProof, accessProof });
      setAccessDiagnostic((current) => ({ ...current, result }));
      if (result.accessProofMatches && result.activationReady && !result.expired && result.remainingViews > 0) {
        toast.success("查询密码证明与当前可用性条件均通过。请将该结果反馈给我。");
      } else {
        toast.error("诊断发现查询密码证明或卡片可用性条件未通过。");
      }
    } catch {
      toast.error("无法完成查询诊断，请重新验证编辑凭证后重试。");
    }
  };

  const updateAuthorization = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!authorizationChange.current || !authorizationChange.next || !authorizationChange.confirm) {
      toast.error("请完整填写当前密码、新密码和确认密码。");
      return;
    }
    if (!useRemoteArchive && authorizationPassword && authorizationChange.current !== authorizationPassword) {
      toast.error("当前授权密码不正确，未作任何修改。");
      return;
    }
    if (authorizationChange.next.length < 6) {
      toast.error("新授权密码至少需要 6 个字符。");
      return;
    }
    if (authorizationChange.next !== authorizationChange.confirm) {
      toast.error("两次输入的新授权密码不一致。");
      return;
    }
    try {
      if (useRemoteArchive) await archiveApi.changeAuthorization(authorizationChange.current, authorizationChange.next);
      setAuthorizationPassword(authorizationChange.next);
      if (!useRemoteArchive) localStorage.setItem(AUTH_STORAGE_KEY, authorizationChange.next);
      setAuthorizationChange({ current: "", next: "", confirm: "" });
      toast.success("授权密码已更新，新密码将立即用于后续卡片授权。");
    } catch {
      toast.error("当前授权密码不正确，未作任何修改。");
    }
  };

  const confirmDelete = async () => {
    if (!editSession) return;
    try {
      if (useRemoteArchive) await archiveApi.remove(editSession.cardId, editSession.editProof);
      removeCard(editSession.cardId, "卡片密文已永久删除，无法恢复。");
      setDeleteDialogOpen(false);
    } catch {
      toast.error("删除请求未通过验证。");
    }
  };

  const copy = async (text: string, label: string) => {
    await navigator.clipboard.writeText(text);
    toast.success(`${label}已复制。`);
  };

  const copyAllCredentials = (credential: NonNullable<typeof latestCredential>) => {
    const accessUrl = `${window.location.origin}/${credential.card.id}/`;
    void copy(`访问编号：${credential.card.id}\n访问地址：${accessUrl}\n查询密码：${credential.accessPassword}\n编辑密码：${credential.editPassword}`, "全部访问凭证");
  };

  const recoverEditPassword = async () => {
    const id = editRecovery.code.trim().toUpperCase();
    if (!id || !editRecovery.password) {
      toast.error("请输入访问编号和查询密码。");
      return;
    }
    setEditRecovery((current) => ({ ...current, working: true, result: "" }));
    try {
      const bootstrap = await archiveApi.bootstrap(id);
      if (bootstrap.card.accessPasswordFormat === "six-digit" && !isSixDigitAccessPassword(editRecovery.password)) {
        throw new ArchiveApiError("查询密码必须是六位数字。", 400);
      }
      const openProof = await makeCredentialProof(editRecovery.password, bootstrap.accessProofSalt);
      const recovered = await archiveApi.recoveryBootstrap(id, openProof);
      const dataKey = await unlockCardKey(recovered.encrypted, editRecovery.password, "access");
      const newEditPassword = makeEditPassword();
      const encrypted = await rewrapCardKey(recovered.encrypted, dataKey, newEditPassword, "edit");
      const editProofSalt = makeProofSalt();
      const editProof = await makeCredentialProof(newEditPassword, editProofSalt);
      const result = await archiveApi.resetEditPassword(id, {
        openProof,
        editSalt: encrypted.editSalt,
        editKeyIv: encrypted.editKeyIv,
        editKeyEnvelope: encrypted.editKeyEnvelope,
        editProofSalt,
        editProof,
        deliveryEditPassword: newEditPassword,
      });
      if (result.mail.status === "sent") {
        setEditRecovery({ code: id, password: "", working: false, result: `新的编辑密码已发送至锁定邮箱（今日已使用 ${result.mail.sentToday}/30 封）。` });
        toast.success("新的编辑密码已发送至锁定邮箱。");
      } else if (result.mail.status === "quota-exhausted") {
        setEditRecovery((current) => ({ ...current, working: false, result: "今日邮件额度已用完，明日请早。" }));
        toast.warning("今日邮件额度已用完，明日请早。");
      } else if (result.mail.status === "unconfigured") {
        setEditRecovery((current) => ({ ...current, working: false, result: "邮件服务尚未配置，未更改编辑凭证。" }));
        toast.error("邮件服务尚未配置，未更改编辑凭证。");
      } else {
        setEditRecovery((current) => ({ ...current, working: false, result: "邮件发送失败，未更改编辑凭证。" }));
        toast.error("邮件发送失败，未更改编辑凭证。");
      }
    } catch (error) {
      const message = error instanceof ArchiveApiError ? error.message : "查询密码不正确、卡片不可用或恢复未完成。";
      setEditRecovery((current) => ({ ...current, working: false, result: message }));
      toast.error(message);
    }
  };

  const editorCard = editSession ? messages.find((item) => item.id === editSession.cardId) : null;

  return (
    <div className="archive-shell min-h-screen text-[#16221d]">
      <aside className="archive-rail">
        <div className="rail-top">
          <a className="brand-lockup" href="#top" aria-label="私语档案首页"><span>私语档案</span></a>
          <span className="archive-edition">个人版 · 01</span>
        </div>
        <div className="rail-copy">
          <p className="eyebrow">PRIVATE MESSAGE ARCHIVE</p>
          <h1>把想说的话，<br />留在一张可控的卡片里。</h1>
          <p>正文只在持有凭证的设备上解密；可设生效、自毁、查看次数与独立编辑凭证。</p>
        </div>
        <div className="rail-stats" aria-label="本地档案状态">
          <div><span>已封存</span><strong>{messages.length.toString().padStart(2, "0")}</strong></div>
          <div><span>已生效可阅</span><strong>{availableCards.toString().padStart(2, "0")}</strong></div>
        </div>
        <div className="rail-bottom">
          <div className="protection-note"><ShieldCheck size={16} /><span>正文以客户端密文保存<br />邮箱只用于主动补发编辑凭证</span></div>
          <a className="rail-manage-link" href="#manage"><PencilLine size={15} /> 管理卡片</a>
          <p>{useRemoteArchive ? "密文由 Cloudflare 档案服务保存。" : "所有演示数据仅保留在当前浏览器。"}</p>
        </div>
      </aside>

      <main id="top" className="archive-main">
        <header className="minimal-header"><a className="minimal-brand" href="#top" aria-label="私语档案首页"><span>私语档案</span></a><div className="minimal-status"><span>已封存</span><strong>{messages.length} 条</strong></div></header>
        <section className="top-fold">
          <div className="top-fold-copy">
            <p className="eyebrow">私密留言板</p>
            <p>正文会先在浏览器中加密，再以密文保存，文字采用端对端加密，后台无法查看文字内容。凭访问编号和查询密码打开卡片；新建时不会发送邮件，只有主动重置编辑凭证时才发送。<strong>创建卡片后，请务必立即记下独立访问地址、查询密码和编辑凭证。</strong></p>
          </div>
        </section>

        <div className="task-heading"><p className="eyebrow">卡片操作</p></div>

        <section className="workspace-grid" aria-label="卡片操作">
          <article id="create" className="archive-card creation-card">
            <div className="card-index">02 · 封存</div>
            <div className="card-heading"><div className="heading-icon"><Plus size={19} /></div><div><p className="eyebrow">新建卡片</p><h3>封存一张卡片</h3></div></div>
            <form onSubmit={createCard} className="archive-form">
              <div className="form-pair"><label><span>署名 <small>可选</small></span><input value={draft.name} onChange={(event) => updateDraft("name", event.target.value)} placeholder="例如：小林" maxLength={20} /></label><label><span>收件人 <b>*</b></span><input value={draft.recipient} onChange={(event) => updateDraft("recipient", event.target.value)} placeholder="写给谁？" maxLength={20} /></label></div>
              <label><span>留言内容 <b>*</b> <small>最多1000汉字</small></span><textarea value={draft.content} onChange={(event) => updateDraft("content", event.target.value)} placeholder="在这里留下想说的话…… 最多1000汉字" rows={6} maxLength={MAX_CARD_CONTENT_LENGTH} /></label>
              <div className="form-pair protect-pair"><label><span><KeyRound size={14} /> 设置查询密码 <b>*</b> <small>六位数字</small></span><input type="password" inputMode="numeric" value={draft.accessPassword} onChange={(event) => updateDraft("accessPassword", onlyAccessPasswordDigits(event.target.value))} placeholder="用于解密阅读卡片，例如：123789" maxLength={6} /></label><label><span><Eye size={14} /> 最大查看次数 <b>*</b></span><input type="number" min="1" max="99" value={draft.maxViews} onChange={(event) => updateDraft("maxViews", event.target.value)} /></label></div>
              <div className="activation-block"><div className="activation-heading"><span><CalendarClock size={14} /> 生效方式 <b>*</b></span><small>自毁时间将从生效时开始计算</small></div><div className="activation-options"><label className={`activation-choice ${draft.activationMode === "immediate" ? "selected" : ""}`}><input type="radio" name="activation-mode" checked={draft.activationMode === "immediate"} onChange={() => updateDraft("activationMode", "immediate")} /><span><Check size={14} /> 即时生效</span><small>授权完成后即可查阅</small></label><label className={`activation-choice ${draft.activationMode === "scheduled" ? "selected" : ""}`}><input type="radio" name="activation-mode" checked={draft.activationMode === "scheduled"} onChange={() => updateDraft("activationMode", "scheduled")} /><span><Clock3 size={14} /> 定时生效</span><small>到设定时间后才可查阅</small></label></div>{draft.activationMode === "scheduled" && <label className="activation-time"><span>开放时间 <b>*</b></span><input type="datetime-local" min={new Date(Date.now() + 60_000).toISOString().slice(0, 16)} value={draft.activationAt} onChange={(event) => updateDraft("activationAt", event.target.value)} /></label>}</div>
              <SelfDestructControls mode={draft.selfDestructMode} onModeChange={(value) => updateDraft("selfDestructMode", value)} customExpiresAt={draft.customExpiresAt} onCustomExpiryChange={(value) => updateDraft("customExpiresAt", value)} minDate={new Date(Date.now() + 120_000).toISOString().slice(0, 16)} name="create-self-destruct-mode" />
              <label className="locked-email-field"><span><Mail size={14} /> 编辑凭证接收邮箱 <small>可选</small></span><input type="text" inputMode="email" value={draft.recipientEmail} onChange={(event) => updateDraft("recipientEmail", event.target.value)} placeholder="recipient@example.com" maxLength={100} autoComplete="email" /><small>仅填写你自己的邮箱；如果不需要编辑留言，可留空。填写邮箱后，仅在主动重置编辑凭证时发送新密码。</small></label>
              <label className="authorization-input"><span><LockKeyhole size={14} /> 输入全局授权密码 <b>*</b></span><input type="password" value={draft.authorizationPassword} onChange={(event) => updateDraft("authorizationPassword", event.target.value)} placeholder="仅授权持有人可封存生效卡片" maxLength={100} /></label>
              <p className="field-note"><ShieldCheck size={14} /> 授权通过后才生成密文与独立编辑密码；创建不发邮件，后续可用查询密码重置并发送新编辑凭证。</p>
              <button className="ink-button" type="submit"><Archive size={17} /> 加密并封存 <ChevronRight size={17} /></button>
            </form>
          </article>

          <article id="access" className="archive-card access-card">
            <div className="card-index">01 · 查阅</div><div className="access-image"><img src="/manus-storage/archive-sealed-note_e0446bdd.jpg" alt="密封的档案留言卡" /></div>
            <div className="card-heading"><div className="heading-icon pale"><Unlock size={19} /></div><div><p className="eyebrow">验证查阅</p><h3>打开一张卡片</h3></div></div>
            <form onSubmit={accessCard} className="archive-form access-form"><label><span>访问编号</span><input value={accessCode} onChange={(event) => setAccessCode(event.target.value)} placeholder="例如：XX-2608-0001" autoCapitalize="characters" /></label><label><span>查询密码</span><input type="password" inputMode="numeric" value={accessPassword} onChange={(event) => setAccessPassword(event.target.value)} placeholder="输入六位数字查询密码" /></label><button className="ink-button secondary" type="submit"><FileKey2 size={17} /> 解密并查看 <ChevronRight size={17} /></button></form>
            {openedCard ? <div className="opened-note" aria-live="polite"><div className="opened-meta"><span>已在本机解密 · {openedCard.card.id}</span><span>{openedCard.card.maxViews - openedCard.card.viewed} 次剩余</span></div><p className="note-recipient">致 {openedCard.card.recipient}</p><p className="note-content">{openedCard.content}</p><p className="note-sender">— {openedCard.card.name} · {formatDate(openedCard.card.createdAt)}</p></div> : <p className="quiet-note">只有已生效、未自毁的卡片才能解密；成功解密后会同步核销一次查看额度。</p>}
          </article>
        </section>

        {latestCredential && <section className="credential-card" aria-live="polite"><div className="issued-mark"><Check size={18} /></div><div><p className="eyebrow">卡片已加密封存</p><div className="credential-title-row"><h3>{isActive(latestCredential.card, nowTick) ? "请保存这组访问凭证" : "卡片已封存，等待生效"}</h3><button className="copy-all-credentials" type="button" onClick={() => copyAllCredentials(latestCredential)}><Clipboard size={14} /> 一键复制全部</button></div><p>{!latestCredential.card.recipientEmail ? "未设置编辑凭证接收邮箱。编辑密码只会在此显示一次，且不能通过邮件重置。" : `绑定邮箱为 ${latestCredential.card.recipientEmail}。查询密码与编辑密码只会在此显示一次；主动重置时发送的新邮件仅携带编辑密码，不包含正文或查询密码。`}</p><p className="mail-delivery-note">{mailDeliveryCopy(latestCredential.mail)}</p></div><div className="credential-stack"><div><small>访问编号</small><span>{latestCredential.card.id}</span><button onClick={() => copy(latestCredential.card.id, "访问编号")} aria-label="复制访问编号"><Clipboard size={15} /></button></div><div><small>独立访问地址</small><span className="access-url" title={`${window.location.origin}/${latestCredential.card.id}/`}>{window.location.origin}/{latestCredential.card.id}/</span><button onClick={() => copy(`${window.location.origin}/${latestCredential.card.id}/`, "独立访问地址")} aria-label="复制独立访问地址"><Clipboard size={15} /></button></div><div className="access-password-credential"><small>查询密码 · 仅本次显示</small><span>{latestCredential.accessPassword}</span><button onClick={() => copy(latestCredential.accessPassword, "查询密码")} aria-label="复制查询密码"><Clipboard size={15} /></button></div><div><small>编辑密码</small><span>{latestCredential.editPassword}</span><button onClick={() => copy(latestCredential.editPassword, "编辑密码")} aria-label="复制编辑密码"><Clipboard size={15} /></button></div></div></section>}

        <section id="manage" className="manage-panel"><div className="manage-copy"><p className="eyebrow">03 · 管理凭证</p><h3>验证编辑凭证</h3><p>请输入访问编号与独立编辑密码以修改卡片正文、调整生效与自毁时间，或立即永久删除密文。</p></div><form onSubmit={unlockEditor} className="manage-unlock-form"><label><span>访问编号</span><input value={editorRequest.code} onChange={(event) => setEditorRequest((current) => ({ ...current, code: event.target.value }))} placeholder="XX-2608-0001" /></label><label><span>编辑密码</span><input type="password" value={editorRequest.password} onChange={(event) => setEditorRequest((current) => ({ ...current, password: event.target.value }))} placeholder="2026-08-12-34-56" /></label><button className="outline-ink-button" type="submit"><PencilLine size={16} /> 验证并管理</button></form><div className="credential-recovery"><div><p>重置并发送编辑密码</p><small>新建或重建后的卡片需输入六位数字查询密码；历史卡片可用原查询密码完成重置并升级。创建时未填写邮箱的卡片会提示“此卡片未设置编辑凭证的接收邮箱”，且不能通过此入口恢复编辑密码。</small></div><form className="recovery-form" onSubmit={(event) => { event.preventDefault(); void recoverEditPassword(); }}><label><span>访问编号</span><input value={editRecovery.code} onChange={(event) => setEditRecovery((current) => ({ ...current, code: event.target.value, result: "" }))} placeholder="XX-2608-0001" autoCapitalize="characters" /></label><label><span>查询密码</span><input type="password" inputMode="numeric" value={editRecovery.password} onChange={(event) => setEditRecovery((current) => ({ ...current, password: event.target.value, result: "" }))} placeholder="六位数字查询密码" autoComplete="off" /></label><button className="outline-ink-button" type="submit" disabled={editRecovery.working}><Mail size={16} /> {editRecovery.working ? "正在重置…" : "重置并发送"}</button></form>{editRecovery.result && <p className="recovery-result" aria-live="polite">{editRecovery.result}</p>}</div></section>

        {editSession && editorCard && <section className="editor-panel"><div className="editor-heading"><div><p className="eyebrow">已验证 · {editorCard.id}</p><h3>编辑加密卡片</h3></div><div className="locked-email-display"><Mail size={15} /><div><small>锁定的编辑凭证接收邮箱</small><span>{editorCard.recipientEmail}</span></div></div></div><form onSubmit={saveEdit} className="archive-form editor-form"><label><span>卡片正文 <b>*</b> <small>最多1000汉字</small></span><textarea value={editSession.content} onChange={(event) => setEditSession((current) => current ? { ...current, content: event.target.value } : current)} rows={8} maxLength={MAX_CARD_CONTENT_LENGTH} /></label><div className="form-pair"><label><span>最大查看次数 <b>*</b></span><input type="number" min={editorCard.viewed} max="99" value={editSession.maxViews} onChange={(event) => setEditSession((current) => current ? { ...current, maxViews: event.target.value } : current)} /></label><div className="edit-status"><small>当前查看状态</small><span>{editorCard.viewed}/{editorCard.maxViews} 次已使用</span></div></div><div className="activation-block"><div className="activation-heading"><span><CalendarClock size={14} /> 生效方式</span><small>调整后以更新设置为准</small></div><div className="activation-options"><label className={`activation-choice ${editSession.activationMode === "immediate" ? "selected" : ""}`}><input type="radio" name="edit-activation-mode" checked={editSession.activationMode === "immediate"} onChange={() => setEditSession((current) => current ? { ...current, activationMode: "immediate" } : current)} /><span><Check size={14} /> 即时生效</span><small>保存后立即可查</small></label><label className={`activation-choice ${editSession.activationMode === "scheduled" ? "selected" : ""}`}><input type="radio" name="edit-activation-mode" checked={editSession.activationMode === "scheduled"} onChange={() => setEditSession((current) => current ? { ...current, activationMode: "scheduled" } : current)} /><span><Clock3 size={14} /> 定时生效</span><small>按指定时间开放</small></label></div>{editSession.activationMode === "scheduled" && <label className="activation-time"><span>开放时间 <b>*</b></span><input type="datetime-local" min={new Date(Date.now() + 60_000).toISOString().slice(0, 16)} value={editSession.activationAt} onChange={(event) => setEditSession((current) => current ? { ...current, activationAt: event.target.value } : current)} /></label>}</div><SelfDestructControls mode={editSession.selfDestructMode} onModeChange={(value) => setEditSession((current) => current ? { ...current, selfDestructMode: value } : current)} customExpiresAt={editSession.customExpiresAt} onCustomExpiryChange={(value) => setEditSession((current) => current ? { ...current, customExpiresAt: value } : current)} minDate={new Date(Date.now() + 120_000).toISOString().slice(0, 16)} name="edit-self-destruct-mode" /><div className="editor-actions"><button className="ink-button" type="submit"><Check size={16} /> 重新加密并保存</button><button className="destruct-button" type="button" onClick={() => setDeleteDialogOpen(true)}><Trash2 size={16} /> 立即永久删除</button></div></form></section>}

        {editSession && editorCard && <section className="access-reset" aria-label="重建查询密码"><div><p>重建查询密码</p><small>使用已验证的编辑凭证重新生成内容密文、访问包装与编辑包装；新的查询密码必须为六位数字；不会发送邮件，也不会改变编辑密码或正文。</small></div><div className="access-reset-fields"><label><span>新的查询密码</span><input type="password" inputMode="numeric" value={accessReset.password} onChange={(event) => setAccessReset((current) => ({ ...current, password: onlyAccessPasswordDigits(event.target.value) }))} maxLength={6} autoComplete="new-password" /></label><label><span>确认查询密码</span><input type="password" inputMode="numeric" value={accessReset.confirm} onChange={(event) => setAccessReset((current) => ({ ...current, confirm: onlyAccessPasswordDigits(event.target.value) }))} maxLength={6} autoComplete="new-password" /></label><button className="outline-ink-button" type="button" onClick={resetAccessPassword}><KeyRound size={16} /> 重建查询密码</button></div><div className="access-diagnostic"><div><p>诊断查询密码</p><small>仅验证密码证明和卡片可用性；不发送正文，也不会消耗查看次数。</small></div><div className="access-reset-fields"><label><span>要诊断的查询密码</span><input type="password" inputMode="numeric" value={accessDiagnostic.password} onChange={(event) => setAccessDiagnostic((current) => ({ ...current, password: event.target.value, result: null }))} autoComplete="off" /></label><button className="outline-ink-button" type="button" onClick={diagnoseAccessPassword}><Fingerprint size={16} /> 诊断查询</button></div>{accessDiagnostic.result && <p className="diagnostic-result">密码证明：{accessDiagnostic.result.accessProofMatches ? "匹配" : "不匹配"}；生效：{accessDiagnostic.result.activationReady ? "已生效" : "未生效"}；自毁：{accessDiagnostic.result.expired ? "已自毁" : "未自毁"}；剩余查看次数：{accessDiagnostic.result.remainingViews}</p>}</div></section>}
        <section className="local-register register-summary" aria-live="polite"><div className="register-heading"><div><p className="eyebrow">04 · {useRemoteArchive ? "密文档案册" : "本地密文档案册"}</p><h3>已封存的卡片</h3><p className="register-privacy-note">主页仅显示总数；访问编号、收件人、邮箱与状态信息不会在此展示。</p></div><div className="register-count" aria-label={`已封存 ${messages.length} 条卡片`}><strong>{messages.length.toString().padStart(2, "0")}</strong><span>条</span></div></div></section>
      </main>

      <Dialog open={deleteDialogOpen} onOpenChange={setDeleteDialogOpen}><DialogContent className="destruct-dialog"><DialogHeader><p className="eyebrow">不可逆操作</p><DialogTitle>永久删除这张卡片？</DialogTitle><DialogDescription>确认后会立即删除{useRemoteArchive ? "档案服务中的" : "本地"}密文、查看状态与编辑路径。此操作不可恢复，也不会发送邮件。</DialogDescription></DialogHeader><DialogFooter><button className="dialog-cancel" type="button" onClick={() => setDeleteDialogOpen(false)}>返回编辑</button><button className="dialog-destruct" type="button" onClick={confirmDelete}><ShieldAlert size={16} /> 确认永久删除</button></DialogFooter></DialogContent></Dialog>
    </div>
  );
}
