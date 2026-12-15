import { Provider, Type } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { JwtModule } from '@nestjs/jwt';
import { InternalTokenGuard } from './auth/internal-token.guard';
import { JWT_AUDIENCE, JWT_ISSUER, JwtAuthGuard } from './auth/jwt-auth.guard';
import { RolesGuard } from './auth/roles.guard';
import { env } from './config';

export const jwtModule = JwtModule.registerAsync({
  global: true,
  useFactory: () => ({
    secret: env('JWT_SECRET'),
    signOptions: { algorithm: 'HS256', expiresIn: env('JWT_EXPIRES_IN', '15m') as any, issuer: JWT_ISSUER, audience: JWT_AUDIENCE },
  }),
});

/**
 * Guards globales, en orden, para TODA ruta del servicio (mediación completa):
 * token interno (solo rutas @InternalOnly) -> JWT -> [guards propios del servicio] -> roles.
 */
export function securityGuards(...extra: Type<unknown>[]): Provider[] {
  return [InternalTokenGuard, JwtAuthGuard, ...extra, RolesGuard].map((g) => ({ provide: APP_GUARD, useClass: g }));
}
