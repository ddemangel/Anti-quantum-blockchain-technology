import { test } from "node:test";
import assert from "node:assert/strict";
import {
  exportSealed,
  fromUtf8,
  generateKemKeyPair,
  importSealed,
  kemPublicKeyOf,
  open,
  openToString,
  seal,
  utf8,
} from "../src/index.js";

test("chiffrement/déchiffrement hybride (texte)", async () => {
  const recipient = generateKemKeyPair();
  const sealed = await seal("message confidentiel", kemPublicKeyOf(recipient));
  assert.equal(await openToString(sealed, recipient), "message confidentiel");
});

test("chiffrement/déchiffrement hybride (octets)", async () => {
  const recipient = generateKemKeyPair();
  const payload = utf8("octets bruts");
  const sealed = await seal(payload, kemPublicKeyOf(recipient));
  assert.deepEqual(await open(sealed, recipient), payload);
  assert.equal(fromUtf8(await open(sealed, recipient)), "octets bruts");
});

test("un chiffré altéré est rejeté", async () => {
  const recipient = generateKemKeyPair();
  const sealed = await seal("intègre", kemPublicKeyOf(recipient));
  const tampered = { ...sealed, ciphertext: Uint8Array.from(sealed.ciphertext) };
  tampered.ciphertext[0] = (tampered.ciphertext[0] ?? 0) ^ 0xff;
  await assert.rejects(() => open(tampered, recipient), /Déchiffrement refusé/);
});

test("un mauvais destinataire ne peut pas déchiffrer", async () => {
  const recipient = generateKemKeyPair();
  const other = generateKemKeyPair();
  const sealed = await seal("pour moi seul", kemPublicKeyOf(recipient));
  await assert.rejects(() => open(sealed, other));
});

test("une suite différente est refusée explicitement", async () => {
  const recipient = generateKemKeyPair("ML-KEM-768");
  const sealed = await seal("niveau", kemPublicKeyOf(recipient));
  const other = { ...recipient, suite: "ML-KEM-1024" as const };
  await assert.rejects(() => open(sealed, other), /SUITE_MISMATCH|Suite/);
});

test("deux chiffrements du même message diffèrent (IV aléatoire)", async () => {
  const recipient = generateKemKeyPair();
  const first = await seal("répétition", kemPublicKeyOf(recipient));
  const second = await seal("répétition", kemPublicKeyOf(recipient));
  assert.notDeepEqual(first.ciphertext, second.ciphertext);
  assert.notDeepEqual(first.ephemeralX25519PublicKey, second.ephemeralX25519PublicKey);
});

test("ML-KEM-1024 est supporté", async () => {
  const recipient = generateKemKeyPair("ML-KEM-1024");
  const sealed = await seal("robuste", kemPublicKeyOf(recipient));
  assert.equal(await openToString(sealed, recipient), "robuste");
});

test("export/import d'un message scellé", async () => {
  const recipient = generateKemKeyPair();
  const sealed = await seal("transport json", kemPublicKeyOf(recipient));
  const roundTrip = importSealed(exportSealed(sealed));
  assert.equal(await openToString(roundTrip, recipient), "transport json");
});
