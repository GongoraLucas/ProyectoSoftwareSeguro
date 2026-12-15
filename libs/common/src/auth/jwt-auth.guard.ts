import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { JwtService } from '@nestjs/jwt';
import { IS_INTERNAL_KEY, IS_PUBLIC_KEY } from './decorators';
import { ALL_ROLES, JwtPayload } from './role.enum';

export const JWT_ISSUER = 'secureshop-users';
export const JWT_AUDIENCE = 'secureshop-api';

/**
 * [S1] CWE-347. Cada microservicio verifica el JWT en CADA solicitud protegida (Zero Trust):
 * firma HS256 (solo ese algoritmo: "none" u otros se rechazan), expiración, emisor y audiencia.
 */
@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(private readonly jwt: JwtService, private readonly reflector: Reflector) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const targets = [ctx.getHandler(), ctx.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) return true;
    if (this.reflector.getAllAndOverride<boolean>(IS_INTERNAL_KEY, targets)) return true;

    const req = ctx.switchToHttp().getRequest();
    const header = req.headers['authorization'];
    if (typeof header !== 'string' || !header.startsWith('Bearer ')) throw new UnauthorizedException('Token requerido');
    try {
      const p = await this.jwt.verifyAsync<JwtPayload>(header.slice(7), {
        algorithms: ['HS256'],
        issuer: JWT_ISSUER,
        audience: JWT_AUDIENCE,
      });
      const validRoles = Array.isArray(p?.roles) && p.roles.every((r) => ALL_ROLES.includes(r));
      if (typeof p?.sub !== 'string' || !validRoles) throw new Error('claims inválidos');
      req.user = { sub: p.sub, email: p.email, roles: p.roles } satisfies JwtPayload;
      return true;
    } catch {
      // Mensaje genérico: no se revela si expiró o si falló la firma (CWE-209)
      throw new UnauthorizedException('Token inválido');
    }
  }
}
