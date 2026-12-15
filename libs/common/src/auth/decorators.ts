import { createParamDecorator, ExecutionContext, SetMetadata } from '@nestjs/common';
import { JwtPayload, Role } from './role.enum';

export const IS_PUBLIC_KEY = 'isPublic';
/** Endpoint sin JWT. Por defecto TODO exige JWT (negar por defecto). */
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);

export const ROLES_KEY = 'roles';
/** Roles autorizados. Un endpoint protegido SIN @Roles se rechaza (ver RolesGuard). */
export const Roles = (...roles: Role[]) => SetMetadata(ROLES_KEY, roles);

export const IS_INTERNAL_KEY = 'isInternal';
/** Endpoint solo para otros microservicios: exige x-internal-token, no JWT de usuario. */
export const InternalOnly = () => SetMetadata(IS_INTERNAL_KEY, true);

/** Usuario autenticado, obtenido del JWT verificado (nunca del body). */
export const CurrentUser = createParamDecorator(
  (_d: unknown, ctx: ExecutionContext): JwtPayload => ctx.switchToHttp().getRequest().user,
);

/** Identificador de correlación de la petición (ver logging/correlation.ts). */
export const CorrelationId = createParamDecorator(
  (_d: unknown, ctx: ExecutionContext): string => ctx.switchToHttp().getRequest().correlationId,
);

/** IP del cliente tal como la ve el servicio. */
export const ClientIp = createParamDecorator(
  (_d: unknown, ctx: ExecutionContext): string | null => ctx.switchToHttp().getRequest().ip ?? null,
);
