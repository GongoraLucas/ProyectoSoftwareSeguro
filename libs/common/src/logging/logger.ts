/**
 * [I3] CWE-532. Registro estructurado (JSON por línea) con redacción de datos sensibles:
 * cualquier clave que parezca contraseña, token, secreto, hash o cabecera de autorización se reemplaza.
 */
const SENSITIVE_KEY = /pass(word)?|token|secret|authorization|cookie|hash|jwt/i;
const BEARER = /Bearer\s+[A-Za-z0-9._-]+/g;
const JWT_LIKE = /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;

export function redact(value: unknown, depth = 0): unknown {
  if (depth > 5) return '[profundidad]';
  if (typeof value === 'string') return value.replace(BEARER, 'Bearer [REDACTADO]').replace(JWT_LIKE, '[REDACTADO]');
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = SENSITIVE_KEY.test(k) ? '[REDACTADO]' : redact(v, depth + 1);
    return out;
  }
  return value;
}

export function logEvent(level: 'info' | 'warn' | 'error', event: string, fields: Record<string, unknown> = {}): void {
  const line = { ts: new Date().toISOString(), level, service: process.env.SERVICE_NAME ?? 'unknown', event, ...(redact(fields) as object) };
  (level === 'error' ? process.stderr : process.stdout).write(JSON.stringify(line) + '\n');
}
