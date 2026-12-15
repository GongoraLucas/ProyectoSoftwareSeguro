import { ArgumentsHost, Catch, ExceptionFilter, HttpException } from '@nestjs/common';
import { logEvent } from '../logging/logger';

/**
 * [I2] CWE-209. Errores esperados: se devuelve el mensaje que escribimos nosotros.
 * Errores inesperados (BD, bug): respuesta genérica con el requestId; el detalle solo va al log interno.
 */
@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const req = ctx.getRequest();
    const res = ctx.getResponse();
    const requestId = req.correlationId;
    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      const body = exception.getResponse();
      const message = typeof body === 'string' ? body : (body as { message?: unknown }).message;
      return res.status(status).json({ statusCode: status, message, requestId });
    }
    const err = exception as { message?: string; code?: string };
    logEvent('error', 'unhandled_error', { correlationId: requestId, path: req.path, error: err?.message, code: err?.code });
    return res.status(500).json({ statusCode: 500, message: 'Error interno. Reporte el requestId a soporte.', requestId });
  }
}

/** JSON malformado o cuerpo demasiado grande: respuesta genérica sin eco del contenido enviado. */
export function bodyParserErrorHandler(err: any, req: any, res: any, next: (e?: unknown) => void) {
  const requestId = req.correlationId;
  if (err?.type === 'entity.too.large') return res.status(413).json({ statusCode: 413, message: 'Cuerpo demasiado grande', requestId });
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ statusCode: 400, message: 'JSON inválido', requestId });
  return next(err);
}
