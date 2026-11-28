/**
 * Security model: Card content is encrypted in the browser with a fresh AES-GCM key.
 * That key is separately wrapped with access and edit credentials; storage receives ciphertext only.
 */
export type CredentialKind = "access" | "edit";

export type EncryptedCardPayload = {
  ciphertext: string;
  contentIv: string;
  accessSalt: string;
  accessKeyIv: string;
  accessKeyEnvelope: string;
  editSalt: string;
  editKeyIv: string;
  editKeyEnvelope: string;
  algorithm: "AES-GCM-PBKDF2-SHA-256";
};

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const PBKDF2_ITERATIONS = 210_000;

export function isSixDigitAccessPassword(value: string) {
  return /^\d{6}$/.test(value);
}

export function onlyAccessPasswordDigits(value: string) {
  return value.replace(/\D/g, "").slice(0, 6);
}

function bytesToBase64(bytes: ArrayBuffer | Uint8Array) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let output = "";
  for (let index = 0; index < view.length; index += 1) output += String.fromCharCode(view[index]);
  return btoa(output);
}

function base64ToBytes(value: string) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function randomBytes(length: number) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function makeProofSalt() {
  return bytesToBase64(randomBytes(16));
}

/** Produces a slow, salted proof for API authorization without transmitting the original credential. */
export async function makeCredentialProof(credential: string, proofSalt: string) {
  const rawSalt = base64ToBytes(proofSalt);
  const material = await crypto.subtle.importKey("raw", textEncoder.encode(credential), "PBKDF2", false, ["deriveBits"]);
  const proof = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: rawSalt, iterations: PBKDF2_ITERATIONS },
    material,
    256,
  );
  return bytesToBase64(proof);
}

async function deriveWrappingKey(password: string, salt: Uint8Array) {
  const material = await crypto.subtle.importKey("raw", textEncoder.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapDataKey(dataKey: CryptoKey, password: string) {
  const rawDataKey = await crypto.subtle.exportKey("raw", dataKey);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const wrappingKey = await deriveWrappingKey(password, salt);
  const envelope = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrappingKey, rawDataKey);
  return { salt: bytesToBase64(salt), iv: bytesToBase64(iv), envelope: bytesToBase64(envelope) };
}

export async function unlockCardKey(payload: EncryptedCardPayload, credential: string, kind: CredentialKind) {
  const salt = base64ToBytes(kind === "access" ? payload.accessSalt : payload.editSalt);
  const iv = base64ToBytes(kind === "access" ? payload.accessKeyIv : payload.editKeyIv);
  const envelope = base64ToBytes(kind === "access" ? payload.accessKeyEnvelope : payload.editKeyEnvelope);
  const wrappingKey = await deriveWrappingKey(credential, salt);
  const rawDataKey = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, wrappingKey, envelope);
  return crypto.subtle.importKey("raw", rawDataKey, { name: "AES-GCM" }, true, ["encrypt", "decrypt"]);
}

/** Rewraps the existing data key without decrypting or exposing the card plaintext. */
export async function rewrapCardKey(payload: EncryptedCardPayload, dataKey: CryptoKey, credential: string, kind: CredentialKind): Promise<EncryptedCardPayload> {
  const wrapped = await wrapDataKey(dataKey, credential);
  if (kind === "access") {
    return { ...payload, accessSalt: wrapped.salt, accessKeyIv: wrapped.iv, accessKeyEnvelope: wrapped.envelope };
  }
  return { ...payload, editSalt: wrapped.salt, editKeyIv: wrapped.iv, editKeyEnvelope: wrapped.envelope };
}

export async function encryptWithCardKey(content: string, dataKey: CryptoKey) {
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, dataKey, textEncoder.encode(content));
  return { ciphertext: bytesToBase64(ciphertext), contentIv: bytesToBase64(iv) };
}

export async function encryptCardContent(content: string, accessPassword: string, editPassword: string): Promise<EncryptedCardPayload> {
  const dataKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const [{ ciphertext, contentIv }, access, edit] = await Promise.all([
    encryptWithCardKey(content, dataKey),
    wrapDataKey(dataKey, accessPassword),
    wrapDataKey(dataKey, editPassword),
  ]);
  return {
    ciphertext,
    contentIv,
    accessSalt: access.salt,
    accessKeyIv: access.iv,
    accessKeyEnvelope: access.envelope,
    editSalt: edit.salt,
    editKeyIv: edit.iv,
    editKeyEnvelope: edit.envelope,
    algorithm: "AES-GCM-PBKDF2-SHA-256",
  };
}

export async function decryptCardContent(payload: EncryptedCardPayload, credential: string, kind: CredentialKind) {
  const dataKey = await unlockCardKey(payload, credential, kind);
  const content = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(payload.contentIv) },
    dataKey,
    base64ToBytes(payload.ciphertext),
  );
  return textDecoder.decode(content);
}

export function makeEditPassword() {
  const now = new Date();
  const year = now.getFullYear();
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const digits = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0");
  return `${year}-${month}-${digits.slice(0, 2)}-${digits.slice(2, 4)}-${digits.slice(4, 6)}`;
}
