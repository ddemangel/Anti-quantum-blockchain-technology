# Journal des modifications

Toutes les évolutions notables sont consignées ici. Le format suit
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le versionnage
sémantique.

## [0.1.0] - 2026-12-23

### Ajouté

- Signatures hybrides Ed25519 + ML-DSA (44, 65, 87), vérification exigeant les
  deux couches.
- Chiffrement hybride X25519 + ML-KEM (512, 768, 1024) avec AES-256-GCM et
  combinateur liant secrets, chiffrés et clés publiques.
- Identité publique `hpq1…` engageant les quatre clés et les suites.
- Enveloppes signées au format JSON canonique.
- Encodages base64url, JSON canonique, comparaison en temps constant.
- ML-DSA-65 comme suite de signature par défaut (catégorie de sécurité 3).
- Démonstration web interactive autonome, sans framework, avec bundle esbuild.
- Suite de tests, exemple exécutable et banc de mesure.
- Intégration continue Node.js 20 et 22.
