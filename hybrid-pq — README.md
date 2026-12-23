# hybrid-pq

Bibliothèque de cryptographie hybride post-quantique, minimaliste et vérifiable.
Elle combine les schémas classiques éprouvés (Ed25519, X25519) et les standards
post-quantiques du NIST (ML-DSA, ML-KEM) pour que la sécurité tienne même si l'une
des deux couches tombe.

- Node.js 20+ et navigateurs modernes, sans binaire natif.
- TypeScript strict, ESM, arborescence secouable, aucune dépendance lourde.
- Signatures hybrides, chiffrement hybride, identité publique et enveloppes signées.
- Suite de tests et intégration continue fournies.
- Démonstration web interactive autonome, sans framework.

## Le problème

Un ordinateur quantique cryptographiquement pertinent casserait les signatures et
les échanges de clés à clé publique utilisés aujourd'hui (RSA, ECDSA, EdDSA,
Diffie-Hellman sur courbes elliptiques). La menace n'est pas seulement future :
des données chiffrées aujourd'hui peuvent être capturées puis déchiffrées plus
tard, une fois la machine disponible. C'est l'attaque « récolter maintenant,
déchiffrer plus tard ».

Les autorités ont fixé le cap. Le NIST a publié les trois premiers standards
post-quantiques le 13 août 2024 : FIPS 203 (ML-KEM, dérivé de CRYSTALS-Kyber),
FIPS 204 (ML-DSA, dérivé de CRYSTALS-Dilithium) et FIPS 205 (SLH-DSA)
([NIST](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)).
Son calendrier de transition prévoit de déprécier la cryptographie à clé publique
vulnérable au quantique après 2030 et de l'interdire après 2035
([NIST IR 8547](https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography)).

## La réponse : hybrider, pas remplacer brutalement

La recommandation convergente des agences est de combiner un schéma classique et
un schéma post-quantique dans un mécanisme hybride. L'ANSSI insiste sur la
nécessité de l'hybridation partout où une protection post-quantique est requise
([ANSSI](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/)).
Le BSI allemand recommande de déployer la cryptographie post-quantique en mode
hybride plutôt qu'isolément
([BSI](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/PQC-joint-statement.pdf?__blob=publicationFile)).

Le raisonnement tient en un tableau.

| Menace | Classique seul (Ed25519, X25519) | Post-quantique seul (ML-DSA, ML-KEM) | Hybride |
| --- | --- | --- | --- |
| Algorithme de Shor | cassé | tient | tient |
| Faille dans le schéma post-quantique | tient | cassé | tient |
| Les deux en même temps | cassé | cassé | cassé |

Une opération n'est acceptée que si les deux couches réussissent. C'est la règle
implémentée partout dans cette bibliothèque : `valid` n'est vrai que si Ed25519
et ML-DSA vérifient, et le déchiffrement n'aboutit que si X25519 et ML-KEM
produisent la même clé.

## Ce que fournit la bibliothèque

1. Signatures hybrides : Ed25519 et ML-DSA signent exactement les mêmes octets,
   et les deux doivent vérifier.
2. Chiffrement hybride : X25519 et ML-KEM dérivent une clé AES-256-GCM, liée aux
   deux secrets, aux deux chiffrés et aux deux clés publiques du destinataire.
3. Identité publique : un identifiant `hpq1…` qui engage les quatre clés
   publiques, pour empêcher la substitution d'une couche.
4. Enveloppes signées : un format JSON stable, prêt à circuler dans une API, une
   file de messages ou du stockage.

## Installation

Le paquet n'est pas encore publié sur npm. Depuis les sources :

```bash
git clone <votre-depot>/hybrid-pq.git
cd hybrid-pq
npm install
npm test
```

Pour l'utiliser dans un autre projet, installez-le depuis le dossier local :

```bash
npm install ../hybrid-pq
```

## Démarrage rapide

```ts
import {
  generateSigningKeyPair,
  signHybrid,
  verifyHybrid,
  verifyKeyOf,
  generateKemKeyPair,
  kemPublicKeyOf,
  seal,
  openToString,
  deriveIdentity,
} from "hybrid-pq";

// 1. Signature hybride (Ed25519 + ML-DSA-65).
const alice = generateSigningKeyPair();
const message = "virement de 10 LAT vers bob";
const signature = signHybrid(message, alice);
const check = verifyHybrid(message, signature, verifyKeyOf(alice));
// check.valid === true, check.ed25519 === true, check.mlDsa === true

// 2. Chiffrement hybride (X25519 + ML-KEM-768 + AES-256-GCM).
const bob = generateKemKeyPair();
const sealed = await seal("note privée pour bob", kemPublicKeyOf(bob));
const clear = await openToString(sealed, bob);

// 3. Identité publique engageant les quatre clés.
const identity = deriveIdentity({
  signing: verifyKeyOf(alice),
  encryption: kemPublicKeyOf(bob),
});
```

Un exemple complet et exécutable se trouve dans `examples/quickstart.ts`
(`npm run demo`).

## Démonstration interactive

Une page autonome montre la double sécurité en direct : cassez la couche ML-DSA
ou Ed25519 et la vérification passe à « Refusé », altérez un chiffré et
l'ouverture échoue, substituez une clé et l'adresse change. Aucun serveur, aucun
framework, les clés restent dans le navigateur.

Ouvrez `examples/browser/index.html` dans un navigateur. Pour la régénérer après
une modification du code :

```bash
npm run build:demo
```

La page est produite à partir de `examples/browser/app.ts` par un bundle esbuild
inliné dans le HTML.

## API

### Signatures hybrides

```ts
generateSigningKeyPair(suite?: SignatureSuiteName): HybridSigningKeyPair
signHybrid(message: Uint8Array | string, keyPair): HybridSignature
verifyHybrid(message, signature, verifyKey): HybridVerifyResult
verifyKeyOf(keyPair): HybridVerifyKey
verifyKeyFingerprint(verifyKey): string
exportVerifyKey(verifyKey) / importVerifyKey(json)
```

`verifyHybrid` renvoie `{ valid, ed25519, mlDsa }`. `valid` n'est vrai que si les
deux couches vérifient. Le message signé est préfixé par un domaine et le nom de
la suite, ce qui empêche toute confusion entre niveaux de sécurité.

### Chiffrement hybride

```ts
generateKemKeyPair(suite?: KemSuiteName): HybridKemKeyPair
seal(message: Uint8Array | string, recipient: HybridKemPublicKey): Promise<SealedMessage>
open(sealed, keyPair): Promise<Uint8Array>
openToString(sealed, keyPair): Promise<string>
kemPublicKeyOf(keyPair): HybridKemPublicKey
exportSealed(sealed) / importSealed(json)
```

La clé AES-256-GCM est calculée par SHA-256 sur un domaine, les deux secrets
partagés, les deux chiffrés et les deux clés publiques du destinataire. Modifier
n'importe quel élément change la clé et fait échouer l'authentification AEAD.

### Identité

```ts
deriveIdentity(keys: IdentityPublicKeys): string   // hpq1 + 40 hex
verifyIdentity(keys, identity): boolean
```

L'identifiant engage les clés de signature et de chiffrement, ainsi que leurs
suites. Remplacer une clé change l'identifiant.

### Enveloppes signées

```ts
signEnvelope(payload: Uint8Array | string, keyPair): SignedEnvelope
verifyEnvelope(envelope, verifyKey): EnvelopeVerification
```

Le contenu signé est la sérialisation JSON canonique de `{ v, suite, payload }`.
`verifyEnvelope` ne renvoie le payload décodé que si l'enveloppe est valide.

## Formats et tailles

Les tailles sont celles des standards, en octets. Elles comptent pour le stockage,
la bande passante et la fragmentation réseau.

| Élément | Taille |
| --- | --- |
| Ed25519 clé publique / signature | 32 / 64 |
| X25519 clé publique | 32 |
| ML-DSA-44 clé publique / signature | 1312 / 2420 |
| ML-DSA-65 clé publique / signature | 1952 / 3309 |
| ML-DSA-87 clé publique / signature | 2592 / 4627 |
| ML-KEM-768 clé publique / chiffré | 1184 / 1088 |
| ML-KEM-512 clé publique / chiffré | 800 / 768 |
| ML-KEM-1024 clé publique / chiffré | 1568 / 1568 |

Conséquences pour une signature hybride en ML-DSA-65, la suite par défaut :
environ 3 373 octets de signature et 1 984 octets de clé publique de
vérification. Pour un chiffrement hybride en ML-KEM-768 : environ 1 120 octets
de chiffré et 1 216 octets de clé publique de chiffrement. Dimensionnez vos
enregistrements en conséquence. En ML-DSA-44, la signature hybride tombe à
environ 2 484 octets et la clé publique à 1 344 octets, au prix d'une catégorie
de sécurité plus basse.

## Performances

Mesures indicatives obtenues avec `npm run bench` sur Node 20, sur une instance
modeste. Les chiffres varient selon la machine.

| Primitive | Temps par opération | Débit |
| --- | --- | --- |
| Signature hybride | 1,93 ms | ~519 op/s |
| Vérification hybride | 1,94 ms | ~514 op/s |
| Scellement hybride | 2,08 ms | ~481 op/s |
| Ouverture hybride | 1,65 ms | ~605 op/s |

La bibliothèque est en JavaScript pur, sans binaire natif : le même code tourne
dans Node.js et dans le navigateur. Pour des débits plus élevés, la parade est
d'ordre architectural (regroupement, parallélisme, cache de vérifications), pas
un changement d'algorithme.

## Intégration en production

Une liste de contrôle avant de brancher cette bibliothèque sur de vrais actifs.

1. N'acceptez jamais une seule couche. La règle est `if (!result.valid) reject`.
2. Liez toujours les clés publiques à l'identité de l'émetteur. Sans cela, un
   attaquant remplace la clé post-quantique par la sienne.
3. Gardez les clés privées hors du processus applicatif quand c'est possible
   (KMS, HSM). Sinon, chiffrez-les au repos et restreignez l'accès.
4. Séparez les clés de signature des clés de chiffrement, et prévoyez leur
   rotation. L'identifiant `hpq1…` change si une clé change : versionnez.
5. Vérifiez les octets exacts reçus. Ne re-sérialisez jamais un message avant de
   vérifier sa signature.
6. Journalisez les échecs de vérification et limitez le débit. Un échec répété
   est un signal, pas un détail.
7. Dimensionnez le stockage et le réseau avec les tailles ci-dessus.
8. Pour TLS et SSH, préférez les mécanismes hybrides déjà standardisés dans ces
   protocoles plutôt que de réimplémenter une poignée de main complète.
9. Faites auditer le code et vos choix de déploiement avant la production.
10. Ajoutez des vecteurs de test figés à votre propre suite pour détecter toute
    régression de format.

## Sécurité et limites

Cette bibliothèque est une implémentation de référence, pas un produit audité.

- Elle n'a pas fait l'objet d'un audit de sécurité indépendant. Ne l'utilisez pas
  pour protéger des secrets de grande valeur sans revue externe.
- Le code JavaScript ne garantit pas un temps constant face aux canaux auxiliaires
  (ramasse-miettes, JIT, cache). Pour des clés à très forte sensibilité, utilisez
  un module matériel ou une implémentation auditée.
- Le combinateur de clés du chiffrement hybride est propre à cette bibliothèque.
  Il lie correctement les secrets et les chiffrés, mais il n'est pas identique à
  une construction standardisée comme X-Wing. Faites-le réviser avant un usage
  critique.
- Le défaut est ML-DSA-65, catégorie de sécurité 3 du NIST, adapté à des
  signatures destinées à vivre au-delà de 2030. ML-DSA-87 (catégorie 5) offre une
  marge maximale. ML-DSA-44 (catégorie 2) reste disponible lorsque la taille de
  signature est fortement contrainte.
- La démonstration et les exemples génèrent des clés de test. Elles ne protègent
  aucun actif réel.
- La bibliothèque ne protège pas contre un adversaire qui contrôle déjà le poste
  de l'utilisateur, l'application ou le canal de distribution du code.

## Feuille de route

- Vecteurs de test interopérables au format JSON.
- Combinateur de clés aligné sur une construction standardisée et documentée.
- Enveloppe signée puis chiffrée, en un seul objet.
- Prise en charge du streaming pour les gros messages.
- Mesures de performance dans le navigateur.
- Publication sur npm et audit externe.

## Contribuer

Les contributions sont bienvenues. Lisez `CONTRIBUTING.md` et lancez `npm test`
avant de proposer une modification. Pour un problème de sécurité, suivez
`SECURITY.md` et n'ouvrez pas d'issue publique.

## Pour aller plus loin

- Standards NIST : [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
  [projet PQC](https://csrc.nist.gov/projects/post-quantum-cryptography).
- Calendrier de transition : [NIST IR 8547](https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography).
- Recommandations françaises : [ANSSI, cryptographie post-quantique](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/).
- Recommandations allemandes : [BSI, déclaration conjointe sur la PQC](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/PQC-joint-statement.pdf?__blob=publicationFile).

## Licence

MIT. Voir `LICENSE`.
