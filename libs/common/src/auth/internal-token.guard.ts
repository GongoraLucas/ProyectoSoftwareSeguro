import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { timingSafeEqual } from 'crypto';
import { IS_INTERNAL_KEY } from './decorators';

export const INTERNAL_HEADER = 'x-internal-token';

/** Comparación en tiempo constante (CWE-208). */
export function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a ?? '');
  const bb = Buffer.from(b ?? '');
  return ba.length > 0 && ba.length === bb.length && timingSafeEqual(ba, bb);
}

/**
 * [S2] CWE-306. Las rutas @InternalOnly exigen el token de servicio (INTERNAL_TOKEN del servicio llamado).
 * Zero Trust: estar en la misma red Docker NO da acceso.
 */
@Injectable()
export class InternalTokenGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(ctx: ExecutionContext): boolean {
    const internal = this.reflector.getAllAndOverride<boolean>(IS_INTERNAL_KEY, [ctx.getHandler(), ctx.getClass()]);
    if (!internal) return true;
    const received = ctx.switchToHttp().getRequest().headers[INTERNAL_HEADER];
    if (typeof received !== 'string' || !safeEqual(received, process.env.INTERNAL_TOKEN ?? '')) {
      throw new UnauthorizedException('Origen no autorizado');
    }
    return true;
  }
}
