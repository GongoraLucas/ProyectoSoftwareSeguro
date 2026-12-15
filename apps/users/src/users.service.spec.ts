import { UnauthorizedException } from '@nestjs/common';
import * as bcrypt from 'bcryptjs';
import { MAX_FAILED_LOGINS, UsersService } from './users.service';

describe('[S3] UsersService.login - bloqueo por fuerza bruta', () => {
  const hash = bcrypt.hashSync('Cliente#2026Demo', 4);
  let user: any, repo: any, service: UsersService;

  beforeEach(() => {
    user = { id: 'u1', email: 'ana@secureshop.test', passwordHash: hash, active: true, failedAttempts: 0, lockedUntil: null, roles: [{ roleCode: 'CLIENTE' }] };
    const qb: any = { addSelect: () => qb, leftJoinAndSelect: () => qb, where: () => qb, getOne: async () => ({ ...user }) };
    repo = {
      createQueryBuilder: () => qb,
      update: jest.fn(async (_w: unknown, patch: any) => Object.assign(user, patch)),
    };
    const ds: any = { getRepository: () => repo };
    service = new UsersService(ds, { signAsync: async () => 'token' } as any);
  });

  it(`bloquea la cuenta tras ${MAX_FAILED_LOGINS} contraseñas erróneas y rechaza incluso la contraseña correcta`, async () => {
    for (let i = 0; i < MAX_FAILED_LOGINS; i++) {
      await expect(service.login({ email: user.email, password: 'Mala#2026xx' }, 'cid-test-1')).rejects.toThrow('Credenciales inválidas');
    }
    expect(user.lockedUntil).toBeInstanceOf(Date);
    await expect(service.login({ email: user.email, password: 'Cliente#2026Demo' }, 'cid-test-1')).rejects.toThrow('Cuenta bloqueada temporalmente');
  });

  it('un usuario desactivado no obtiene token aunque la contraseña sea correcta', async () => {
    user.active = false;
    await expect(service.login({ email: user.email, password: 'Cliente#2026Demo' }, 'cid-test-1')).rejects.toThrow(UnauthorizedException);
  });
});
