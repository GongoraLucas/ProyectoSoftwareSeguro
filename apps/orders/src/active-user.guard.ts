import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_INTERNAL_KEY, IS_PUBLIC_KEY, JwtPayload, logEvent } from '@app/common';
import { UsersClient } from './clients';

/**
 * [E3] CWE-613. Zero Trust en cada solicitud protegida: además de verificar el JWT, Órdenes consulta
 * al MS Usuarios el estado ACTUAL del solicitante. Si no existe o está desactivado -> 403, aunque
 * su token siga vigente. Los roles que valen son los actuales, no los del token.
 * Si Usuarios no responde -> 503 (falla cerrado).
 */
@Injectable()
export class ActiveUserGuard implements CanActivate {
  constructor(private readonly reflector: Reflector, private readonly users: UsersClient) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const targets = [ctx.getHandler(), ctx.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) return true;
    if (this.reflector.getAllAndOverride<boolean>(IS_INTERNAL_KEY, targets)) return true;
    const req = ctx.switchToHttp().getRequest();
    const user: JwtPayload = req.user;
    const current = await this.users.getUser(user.sub, req.correlationId);
    if (!current || !current.active) {
      logEvent('warn', 'user_not_enabled', { correlationId: req.correlationId, userId: user.sub });
      throw new ForbiddenException('Usuario no habilitado');
    }
    req.user = { ...user, roles: current.roles };
    return true;
  }
}
