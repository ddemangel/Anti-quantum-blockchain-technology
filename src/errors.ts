/** Erreur typée de la bibliothèque, avec un code stable pour l'exploitation. */
export class HybridPqError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "HybridPqError";
    this.code = code;
  }
}

/** Échec d'authentification lors du déchiffrement (AEAD). */
export function isAuthenticationError(error: unknown): boolean {
  return error instanceof Error && /operation.?error|decrypt|tag/iu.test(error.message);
}
