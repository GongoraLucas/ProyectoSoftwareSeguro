import { ForbiddenException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ROLES_KEY } from './decorators';
import { Role } from './role.enum';
import { RolesGuard } from './roles.guard';

describe('[E1] RolesGuard (negar por defecto)', () => {
  const ctx = (user: unknown) =>
    ({ getHandler: () => null, getClass: () => null, switchToHttp: () => ({ getRequest: () => ({ user }) }) }) as any;
  const guard = (required?: Role[]) =>
    new RolesGuard({ getAllAndOverride: (key: string) => (key === ROLES_KEY ? required : undefined) } as unknown as Reflector);

  it('permite si el usuario tiene uno de los roles declarados', () => {
    expect(guard([Role.CLIENTE]).canActivate(ctx({ roles: [Role.CLIENTE] }))).toBe(true);
  });
  it('rechaza con 403 si no tiene el rol', () => {
    expect(() => guard([Role.CLIENTE]).canActivate(ctx({ roles: [Role.ADMIN] }))).toThrow(ForbiddenException);
  });
  it('rechaza una ruta protegida que no declara @Roles', () => {
    expect(() => guard(undefined).canActivate(ctx({ roles: [Role.ADMIN] }))).toThrow(ForbiddenException);
  });
});
