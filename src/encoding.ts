/**
 * Encodages déterministes et utilitaires binaires.
 *
 * Toutes les fonctions de ce module sont isomorphes : elles fonctionnent
 * à l'identique dans Node.js (>= 20) et dans les navigateurs modernes.
 */
import { concatBytes, bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

export { concatBytes, bytesToHex, hexToBytes };

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Encode une chaîne en UTF-8. */
export function utf8(value: string): Uint8Array {
  return encoder.encode(value);
}

/** Décode des octets UTF-8 en chaîne. */
export function fromUtf8(value: Uint8Array): string {
  return decoder.decode(value);
}

/** Génère `length` octets aléatoires cryptographiquement sûrs. */
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

/**
 * Sérialisation JSON canonique : clés d'objet triées par ordre lexicographique,
 * récursivement. Deux structures équivalentes produisent exactement les mêmes
 * octets, ce qui est indispensable avant toute signature.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry !== undefined) sorted[key] = sortValue(entry);
    }
    return sorted;
  }
  return value;
}

/** Encode en base64url sans remplissage (compatible JOSE). */
export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/u, "");
}

/** Décode une chaîne base64url (avec ou sans remplissage). */
export function fromBase64Url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const remainder = normalized.length % 4;
  const padded = remainder === 0 ? normalized : normalized + "=".repeat(4 - remainder);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** Compare deux tableaux d'octets en temps constant (taille constante). */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

/** Longueur préfixée sur 4 octets big-endian, pour un cadrage non ambigu. */
export function lengthPrefix(bytes: Uint8Array): Uint8Array {
  const header = new Uint8Array(4);
  new DataView(header.buffer).setUint32(0, bytes.length, false);
  return concatBytes(header, bytes);
}
