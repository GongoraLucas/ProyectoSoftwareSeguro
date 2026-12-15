import { BadGatewayException, ServiceUnavailableException } from '@nestjs/common';
import { INTERNAL_HEADER } from '../auth/internal-token.guard';
import { CORRELATION_HEADER } from '../logging/correlation';
import { logEvent } from '../logging/logger';

export const DEPENDENCY_TIMEOUT_MS = 3000;

/**
 * Cliente HTTP entre microservicios.
 * - [S2] Envía el token del servicio llamado.
 * - [D2] CWE-1088: timeout; dependencia caída o lenta -> 503 (falla cerrado, nunca "deja pasar").
 * - Propaga el identificador de correlación.
 * - Devuelve null si el recurso no existe (404); cualquier otro estado inesperado -> 502.
 * La forma del cuerpo la valida quien llama (ver apps/orders/src/clients.ts).
 */
export async function internalGet(
  service: string,
  url: string,
  token: string,
  correlationId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<unknown | null> {
  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: 'GET',
      headers: { [INTERNAL_HEADER]: token, [CORRELATION_HEADER]: correlationId, accept: 'application/json' },
      signal: AbortSignal.timeout(DEPENDENCY_TIMEOUT_MS),
    });
  } catch (e) {
    logEvent('warn', 'dependency_unavailable', { correlationId, dependency: service, error: (e as Error).name });
    throw new ServiceUnavailableException(`Servicio de ${service} no disponible`);
  }
  if (res.status === 404) return null;
  if (!res.ok) {
    logEvent('warn', 'dependency_bad_status', { correlationId, dependency: service, status: res.status });
    throw new BadGatewayException(`Respuesta inválida del servicio de ${service}`);
  }
  try {
    return await res.json();
  } catch {
    throw new BadGatewayException(`Respuesta inválida del servicio de ${service}`);
  }
}
