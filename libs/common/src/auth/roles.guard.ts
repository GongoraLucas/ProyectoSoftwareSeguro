import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_INTERNAL_KEY, IS_PUBLIC_KEY, ROLES_KEY } from './decorators';
import { JwtPayload, Role } from './role.enum';

/**
 * [E1] CWE-862. Mínimo privilegio y negar por defecto: toda ruta protegida debe declarar @Roles;
 * si no lo hace, nadie entra. El usuario necesita al menos uno de los roles declarados.
 */
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(ctx: ExecutionContext): boolean {
    const targets = [ctx.getHandler(), ctx.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) return true;
    if (this.reflector.getAllAndOverride<boolean>(IS_INTERNAL_KEY, targets)) return true;
    const required = this.reflector.getAllAndOverride<Role[]>(ROLES_KEY, targets) ?? [];
    const user: JwtPayload | undefined = ctx.switchToHttp().getRequest().user;
    if (required.length === 0 || !user?.roles?.some((r) => required.includes(r))) {
      throw new ForbiddenException('No tiene permisos para esta acción');
    }
    return true;
  }
}
