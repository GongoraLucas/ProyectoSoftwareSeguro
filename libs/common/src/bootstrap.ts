import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { AllExceptionsFilter, bodyParserErrorHandler } from './http/exceptions.filter';
import { correlationMiddleware } from './logging/correlation';
import { logEvent } from './logging/logger';

export const BODY_LIMIT = '16kb';

/**
 * Arranque común:
 * - [R3] correlación de peticiones; [D1] límite de cuerpo; [I2] errores genéricos;
 * - [T1][T2][E2] ValidationPipe con lista blanca: campos no declarados en el DTO -> 400.
 */
export async function bootstrapService(module: unknown, port: number) {
  const app = await NestFactory.create<NestExpressApplication>(module as any, { bodyParser: false, logger: ['error', 'warn'] });
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(correlationMiddleware);
  app.useBodyParser('json', { limit: BODY_LIMIT });
  app.use(bodyParserErrorHandler);
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }));
  app.useGlobalFilters(new AllExceptionsFilter());
  app.enableShutdownHooks();
  await app.listen(port, '0.0.0.0');
  logEvent('info', 'service_started', { port });
  return app;
}
