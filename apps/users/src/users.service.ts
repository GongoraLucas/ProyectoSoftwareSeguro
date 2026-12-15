import { Injectable, NotFoundException, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { InjectDataSource } from '@nestjs/typeorm';
import * as bcrypt from 'bcryptjs';
import { randomUUID } from 'crypto';
import { DataSource } from 'typeorm';
import { JwtPayload, logEvent, Role } from '@app/common';
import { LoginDto, RegisterDto } from './dto';
import { User, UserRole } from './entities';

export const BCRYPT_COST = 12;
export const MAX_FAILED_LOGINS = 5;
export const LOCK_MINUTES = 15;
// Hash de relleno con el MISMO coste: el tiempo de respuesta no revela si el correo existe.
const DUMMY_HASH = bcrypt.hashSync('relleno-no-usado', BCRYPT_COST);

export interface UserView { id: string; email: string; fullName: string; active: boolean; roles: Role[] }

/** Vista pública: nunca hash, intentos fallidos ni bloqueo. */
export const toView = (u: User): UserView => ({
  id: u.id, email: u.email, fullName: u.fullName, active: u.active, roles: u.roles.map((r) => r.roleCode as Role),
});

@Injectable()
export class UsersService {
  constructor(@InjectDataSource() private readonly ds: DataSource, private readonly jwt: JwtService) {}

  /** Registro público: siempre rol CLIENTE, usuario + rol en una transacción. */
  async register(dto: RegisterDto, correlationId: string): Promise<UserView> {
    const passwordHash = await bcrypt.hash(dto.password, BCRYPT_COST);
    const existing = await this.ds.getRepository(User).findOne({ where: { email: dto.email } });
    // Correo ya registrado: misma respuesta que un alta nueva, sin crear nada (anti-enumeración).
    if (existing) return { id: randomUUID(), email: dto.email, fullName: dto.fullName, active: true, roles: [Role.CLIENTE] };
    const id = await this.ds.transaction(async (em) => {
      const u = await em.getRepository(User).save(
        em.getRepository(User).create({ email: dto.email, fullName: dto.fullName, passwordHash, active: true, failedAttempts: 0, lockedUntil: null }),
      );
      await em.getRepository(UserRole).insert({ userId: u.id, roleCode: Role.CLIENTE });
      return u.id;
    });
    logEvent('info', 'user_registered', { correlationId, userId: id });
    return this.findOne(id);
  }

  /** [S3] CWE-307: tras 5 fallos seguidos la cuenta se bloquea 15 minutos. */
  async login(dto: LoginDto, correlationId: string) {
    const repo = this.ds.getRepository(User);
    const user = await repo.createQueryBuilder('u').addSelect('u.passwordHash').leftJoinAndSelect('u.roles', 'r')
      .where('u.email = :email', { email: dto.email }).getOne();
    const invalid = new UnauthorizedException('Credenciales inválidas');
    if (!user) {
      await bcrypt.compare(dto.password, DUMMY_HASH);
      logEvent('warn', 'login_failed', { correlationId, reason: 'unknown_user' });
      throw invalid;
    }
    if (user.lockedUntil && user.lockedUntil.getTime() > Date.now()) {
      logEvent('warn', 'login_blocked', { correlationId, userId: user.id });
      throw new UnauthorizedException('Cuenta bloqueada temporalmente');
    }
    const ok = await bcrypt.compare(dto.password, user.passwordHash);
    if (!ok || !user.active) {
      const attempts = ok ? user.failedAttempts : user.failedAttempts + 1;
      const locked = attempts >= MAX_FAILED_LOGINS;
      await repo.update({ id: user.id }, {
        failedAttempts: locked ? 0 : attempts,
        lockedUntil: locked ? new Date(Date.now() + LOCK_MINUTES * 60_000) : user.lockedUntil,
      });
      logEvent('warn', locked ? 'account_locked' : 'login_failed', { correlationId, userId: user.id, active: user.active });
      throw invalid;
    }
    await repo.update({ id: user.id }, { failedAttempts: 0, lockedUntil: null });
    const payload: JwtPayload = { sub: user.id, email: user.email, roles: user.roles.map((r) => r.roleCode as Role) };
    const accessToken = await this.jwt.signAsync(payload);
    logEvent('info', 'login_success', { correlationId, userId: user.id });
    return { accessToken, tokenType: 'Bearer', expiresIn: process.env.JWT_EXPIRES_IN ?? '15m', roles: payload.roles };
  }

  async findOne(id: string): Promise<UserView> {
    const u = await this.ds.getRepository(User).findOne({ where: { id } });
    if (!u) throw new NotFoundException('Usuario no encontrado');
    return toView(u);
  }

  async findAll(page: number, limit: number) {
    const [items, total] = await this.ds.getRepository(User).findAndCount({ order: { createdAt: 'ASC' }, skip: (page - 1) * limit, take: limit });
    return { items: items.map(toView), total, page, limit };
  }
}
