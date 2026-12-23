/**
 * Démarrage rapide : signature hybride, chiffrement hybride, identité.
 * Lancer avec `npm run demo`.
 */
import {
  deriveIdentity,
  generateKemKeyPair,
  generateSigningKeyPair,
  kemPublicKeyOf,
  openToString,
  seal,
  signHybrid,
  verifyHybrid,
  verifyIdentity,
  verifyKeyOf,
} from "../src/index.js";

async function main() {
  // 1. Signatures hybrides (Ed25519 + ML-DSA-44).
  const alice = generateSigningKeyPair();
  const message = "virement de 10 LAT vers bob";
  const signature = signHybrid(message, alice);
  const check = verifyHybrid(message, signature, verifyKeyOf(alice));
  console.log("signature hybride :", check);

  // 2. Chiffrement hybride (X25519 + ML-KEM-768 + AES-256-GCM).
  const bob = generateKemKeyPair();
  const sealed = await seal("note privée pour bob", kemPublicKeyOf(bob));
  console.log("message scellé    :", await openToString(sealed, bob));

  // 3. Identité publique engageant les quatre clés.
  const identity = deriveIdentity({
    signing: verifyKeyOf(alice),
    encryption: kemPublicKeyOf(bob),
  });
  console.log("identité          :", identity);
  console.log(
    "identité vérifiée :",
    verifyIdentity({ signing: verifyKeyOf(alice), encryption: kemPublicKeyOf(bob) }, identity),
  );

  // 4. Une seule couche ne suffit jamais : on casse la signature ML-DSA.
  const broken = { ed25519: signature.ed25519, mlDsa: new Uint8Array(signature.mlDsa.length) };
  console.log("ML-DSA cassé      :", verifyHybrid(message, broken, verifyKeyOf(alice)));
}

await main();
