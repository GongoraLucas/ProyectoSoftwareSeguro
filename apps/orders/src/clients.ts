import { BadGatewayException, Injectable } from '@nestjs/common';
import { plainToInstance } from 'class-transformer';
import { IsArray, IsBoolean, IsIn, IsString, IsUUID, Length, Matches, validateSync } from 'class-validator';
import { ALL_ROLES, env, internalGet, Role } from '@app/common';

/**
 * [T4] Zero Trust con las dependencias: la respuesta de Usuarios y Productos se valida
 * (forma, tipos, formato del precio e identificador pedido) antes de usarla. Si no cumple -> 502.
 */
export class RemoteUser {
  @IsUUID('all') id!: string;
  @IsString() email!: string;
  @IsBoolean() active!: boolean;
  @IsArray() @IsIn(ALL_ROLES, { each: true }) roles!: Role[];
}

export class RemoteProduct {
  @IsUUID('all') id!: string;
  @Matches(/^[A-Z0-9-]{3,20}$/) sku!: string;
  @IsString() @Length(2, 100) name!: string;
  // Decimal con exactamente 2 decimales, > 0 y <= 100000.00 (mismo rango que el CHECK de products_db)
  @Matches(/^(?:100000\.00|\d{1,5}\.\d{2})$/) @Matches(/[1-9]/) price!: string;
  @IsBoolean() active!: boolean;
}

export function parseDependency<T extends object>(cls: new () => T, data: unknown, expectedId: string, service: string): T {
  const obj = plainToInstance(cls, data ?? {}) as T & { id?: string };
  const errors = typeof data === 'object' && data !== null ? validateSync(obj, { whitelist: true }) : [{}];
  if (errors.length > 0 || obj.id !== expectedId) throw new BadGatewayException(`Respuesta inválida del servicio de ${service}`);
  return obj;
}

@Injectable()
export class UsersClient {
  private readonly base = env('USERS_URL');
  private readonly token = env('USERS_INTERNAL_TOKEN');
  fetchImpl: typeof fetch = fetch;

  async getUser(id: string, correlationId: string): Promise<RemoteUser | null> {
    const data = await internalGet('usuarios', `${this.base}/internal/users/${id}`, this.token, correlationId, this.fetchImpl);
    return data === null ? null : parseDependency(RemoteUser, data, id, 'usuarios');
  }
}

@Injectable()
export class ProductsClient {
  private readonly base = env('PRODUCTS_URL');
  private readonly token = env('PRODUCTS_INTERNAL_TOKEN');
  fetchImpl: typeof fetch = fetch;

  async getProduct(id: string, correlationId: string): Promise<RemoteProduct | null> {
    const data = await internalGet('productos', `${this.base}/internal/products/${id}`, this.token, correlationId, this.fetchImpl);
    return data === null ? null : parseDependency(RemoteProduct, data, id, 'productos');
  }
}
