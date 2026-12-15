/** Roles de la aplicación. La matriz de permisos está en README.md (sección "Roles y reglas de acceso"). */
export enum Role {
  ADMIN = 'ADMIN',
  OPERADOR = 'OPERADOR',
  CLIENTE = 'CLIENTE',
}
export const ALL_ROLES = Object.values(Role);

/** Claims del JWT. Nunca datos sensibles. */
export interface JwtPayload {
  sub: string;
  email: string;
  roles: Role[];
}
