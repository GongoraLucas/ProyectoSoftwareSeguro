/** Configuración desde el entorno (CWE-798: ningún secreto en el código). Falla al arrancar si falta algo. */
export function env(name: string, fallback?: string): string {
  const v = process.env[name] ?? fallback;
  if (v === undefined || v === '') throw new Error(`Falta la variable de entorno ${name}`);
  return v;
}

/** Los secretos deben tener al menos 32 caracteres. */
export function assertSecrets(names: string[]): void {
  for (const n of names) {
    if ((process.env[n] ?? '').length < 32) throw new Error(`El secreto ${n} falta o tiene menos de 32 caracteres`);
  }
}
