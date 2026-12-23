import { test } from "node:test";
import assert from "node:assert/strict";
import {
  deriveIdentity,
  generateKemKeyPair,
  generateSigningKeyPair,
  kemPublicKeyOf,
  verifyIdentity,
  verifyKeyOf,
  type IdentityPublicKeys,
} from "../src/index.js";

function identityKeys(): IdentityPublicKeys {
  return {
    signing: verifyKeyOf(generateSigningKeyPair()),
    encryption: kemPublicKeyOf(generateKemKeyPair()),
  };
}

test("l'identifiant est déterministe pour les mêmes clés", () => {
  const keys = identityKeys();
  assert.equal(deriveIdentity(keys), deriveIdentity(keys));
  assert.match(deriveIdentity(keys), /^hpq1[0-9a-f]{40}$/u);
});

test("changer une clé publique change l'identifiant", () => {
  const base = identityKeys();
  const other = identityKeys();
  assert.notEqual(deriveIdentity(base), deriveIdentity(other));
});

test("changer seulement la clé ML-KEM change l'identifiant", () => {
  const base = identityKeys();
  const replaced = identityKeys();
  const mixed: IdentityPublicKeys = {
    signing: base.signing,
    encryption: replaced.encryption,
  };
  assert.notEqual(deriveIdentity(base), deriveIdentity(mixed));
});

test("verifyIdentity confirme la bonne paire et rejette l'autre", () => {
  const keys = identityKeys();
  const identity = deriveIdentity(keys);
  assert.equal(verifyIdentity(keys, identity), true);
  assert.equal(verifyIdentity(identityKeys(), identity), false);
});
