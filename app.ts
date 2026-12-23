/**
 * Démonstration navigateur de hybrid-pq. Code volontairement sans framework.
 * Ce fichier est regroupé dans un bundle autonome par `npm run build:demo`.
 */
import {
  deriveIdentity,
  generateKemKeyPair,
  generateSigningKeyPair,
  kemPublicKeyOf,
  openToString,
  seal,
  signHybrid,
  signatureSizes,
  verifyHybrid,
  verifyKeyOf,
  type HybridVerifyResult,
  type SealedMessage,
} from "../../src/index.js";

function el<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Élément introuvable : ${id}`);
  return element as T;
}

const message = el<HTMLTextAreaElement>("message");
const plaintext = el<HTMLInputElement>("plaintext");
const edBadge = el<HTMLSpanElement>("ed-badge");
const mlBadge = el<HTMLSpanElement>("ml-badge");
const verdict = el<HTMLSpanElement>("verdict");
const sigSize = el<HTMLElement>("sig-size");
const sigPub = el<HTMLElement>("sig-pub");
const signSuite = el<HTMLSpanElement>("sign-suite");
const kemSuite = el<HTMLSpanElement>("kem-suite");
const cipherStatus = el<HTMLDivElement>("cipher-status");
const openResult = el<HTMLDivElement>("open-result");
const cipherSize = el<HTMLElement>("cipher-size");
const identity = el<HTMLElement>("identity");
const identityNote = el<HTMLDivElement>("identity-note");

let signingKeys = generateSigningKeyPair();
let verifyKey = verifyKeyOf(signingKeys);
let kemKeys = generateKemKeyPair();
let kemPublic = kemPublicKeyOf(kemKeys);
let sealed: SealedMessage | null = null;
let activeSealed: SealedMessage | null = null;

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function setBadge(element: HTMLElement, label: string, ok: boolean): void {
  element.dataset.state = ok ? "ok" : "ko";
  const dot = document.createElement("span");
  dot.className = "dot";
  element.replaceChildren(dot, document.createTextNode(`${label} : ${ok ? "valide" : "invalide"}`));
}

function setStatus(element: HTMLElement, state: "ok" | "ko" | "idle", text: string): void {
  if (state === "idle") delete element.dataset.state;
  else element.dataset.state = state;
  element.textContent = text;
}

function renderSignature(result: HybridVerifyResult): void {
  setBadge(edBadge, "Ed25519", result.ed25519);
  setBadge(mlBadge, "ML-DSA", result.mlDsa);
  verdict.dataset.state = result.valid ? "ok" : "ko";
  verdict.textContent = result.valid ? "Accepté" : "Refusé";
}

function refreshIdentity(): void {
  identity.textContent = deriveIdentity({ signing: verifyKey, encryption: kemPublic });
}

function showSizes(): void {
  const sizes = signatureSizes(signingKeys.suite);
  signSuite.textContent = signingKeys.suite;
  kemSuite.textContent = kemKeys.suite;
  sigSize.textContent = `${sizes.signature + 64} octets (${sizes.signature} + 64)`;
  sigPub.textContent = `${sizes.publicKey + 32} octets (${sizes.publicKey} + 32)`;
}

function signCurrent(): void {
  const text = message.value;
  const signature = signHybrid(text, signingKeys);
  renderSignature(verifyHybrid(text, signature, verifyKey));
}

el("sign").addEventListener("click", () => {
  signCurrent();
});

el("break-mldsa").addEventListener("click", () => {
  const text = message.value;
  const good = signHybrid(text, signingKeys);
  const broken = {
    ed25519: good.ed25519,
    mlDsa: randomBytes(signatureSizes(signingKeys.suite).signature),
  };
  renderSignature(verifyHybrid(text, broken, verifyKey));
});

el("break-ed").addEventListener("click", () => {
  const text = message.value;
  const good = signHybrid(text, signingKeys);
  const broken = { ed25519: randomBytes(64), mlDsa: good.mlDsa };
  renderSignature(verifyHybrid(text, broken, verifyKey));
});

async function sealCurrent(): Promise<void> {
  try {
    sealed = await seal(plaintext.value, kemPublic);
    activeSealed = sealed;
    cipherSize.textContent = `${sealed.ciphertext.length} octets chiffrés, ${sealed.ephemeralX25519PublicKey.length + sealed.mlKemCiphertext.length} octets de matériel de clé`;
    setStatus(cipherStatus, "ok", "Message scellé avec la clé hybride du destinataire.");
    setStatus(openResult, "idle", "");
  } catch (cause) {
    setStatus(cipherStatus, "ko", cause instanceof Error ? cause.message : "Scellement impossible.");
  }
}

el("seal").addEventListener("click", () => {
  void sealCurrent();
});

el("tamper").addEventListener("click", () => {
  void (async () => {
    if (!sealed) await sealCurrent();
    if (!sealed) return;
    const copy = Uint8Array.from(sealed.ciphertext);
    copy[0] = (copy[0] ?? 0) ^ 0xff;
    activeSealed = { ...sealed, ciphertext: copy };
    setStatus(cipherStatus, "ko", "Chiffré altéré d'un octet. L'ouverture doit maintenant échouer.");
    setStatus(openResult, "idle", "");
  })();
});

el("open").addEventListener("click", () => {
  void (async () => {
    if (!activeSealed) {
      setStatus(openResult, "ko", "Scellez d'abord un message.");
      return;
    }
    try {
      const text = await openToString(activeSealed, kemKeys);
      setStatus(openResult, "ok", `Déchiffré : ${text}`);
    } catch {
      setStatus(openResult, "ko", "Refusé : message altéré ou mauvaise clé.");
    }
  })();
});

el("rotate-kem").addEventListener("click", () => {
  kemKeys = generateKemKeyPair();
  kemPublic = kemPublicKeyOf(kemKeys);
  sealed = null;
  activeSealed = null;
  refreshIdentity();
  showSizes();
  setStatus(identityNote, "ok", "Nouvelle clé ML-KEM : l'adresse a changé, la précédente n'est plus valable.");
  setStatus(cipherStatus, "idle", "Clé de chiffrement changée. Scellez un nouveau message.");
  setStatus(openResult, "idle", "");
  cipherSize.textContent = "—";
});

refreshIdentity();
showSizes();
signCurrent();
