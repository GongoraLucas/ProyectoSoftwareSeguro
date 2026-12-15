import { randomUUID } from 'crypto';
import { logEvent } from './logger';

/** Formato aceptado para X-Request-Id: evita inyección en registros (CWE-117) y valores gigantes. */
export const CORRELATION_RE = /^[A-Za-z0-9-]{8,64}$/;
export const CORRELATION_HEADER = 'x-request-id';

/**
 * [R3] Middleware de correlación: reutiliza el X-Request-Id recibido solo si cumple el formato;
 * si no, genera uno nuevo. Se devuelve en la respuesta, se propaga a los servicios de los que
 * depende Órdenes y se guarda en la auditoría.
 */
export function correlationMiddleware(req: any, res: any, next: () => void) {
  const incoming = req.headers[CORRELATION_HEADER];
  const id = typeof incoming === 'string' && CORRELATION_RE.test(incoming) ? incoming : randomUUID();
  req.correlationId = id;
  req.headers[CORRELATION_HEADER] = id;
  res.setHeader('X-Request-Id', id);
  const start = Date.now();
  res.on('finish', () => {
    // Nunca se registran cabeceras ni cuerpos: solo metadatos de la petición.
    logEvent(res.statusCode >= 500 ? 'error' : 'info', 'http_request', {
      correlationId: id,
      method: req.method,
      path: req.path,
      status: res.statusCode,
      ms: Date.now() - start,
      userId: req.user?.sub ?? null,
    });
  });
  next();
}
