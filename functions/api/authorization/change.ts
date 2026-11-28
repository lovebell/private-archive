import { badRequest, checkIpAttempt, json, nowIso, readJson, type ArchiveEnv, updateAuthorization, verifyAuthorization } from "../../_lib/archive";

export const onRequestPost: PagesFunction<ArchiveEnv> = async ({ request, env }) => {
  const body = await readJson<{ currentPassword?: string; newPassword?: string }>(request);
  if (!body?.currentPassword || !body.newPassword || body.newPassword.length < 6) return badRequest("新授权密码至少需要 6 个字符。");
  const ipAttempt = await checkIpAttempt(env, "authorization", request, 20, 900);
  if (!ipAttempt.allowed) return json({ error: "授权尝试过于频繁，请稍后再试。" }, 429);
  if (!(await verifyAuthorization(env, body.currentPassword))) return json({ error: "当前授权密码不正确。" }, 403);
  await updateAuthorization(env, body.newPassword);
  return json({ updatedAt: nowIso() });
};
