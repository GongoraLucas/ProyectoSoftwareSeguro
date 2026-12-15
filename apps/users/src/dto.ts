import { Transform, Type } from 'class-transformer';
import { IsEmail, IsInt, IsNotEmpty, IsOptional, IsString, IsStrongPassword, Length, Matches, Max, MaxLength, Min } from 'class-validator';

const lower = ({ value }: { value: unknown }) => (typeof value === 'string' ? value.trim().toLowerCase() : value);

/** Sin campo "roles": si se envía, el ValidationPipe responde 400 ([E2] CWE-915). */
export class RegisterDto {
  @Transform(lower) @IsEmail() @MaxLength(120) email!: string;

  @Transform(({ value }) => (typeof value === 'string' ? value.trim().replace(/\s+/g, ' ') : value))
  @IsString() @Length(2, 80) @Matches(/^[\p{L} .'-]+$/u, { message: 'fullName contiene caracteres no permitidos' })
  fullName!: string;

  @IsString() @MaxLength(72)
  @IsStrongPassword({ minLength: 10, minLowercase: 1, minUppercase: 1, minNumbers: 1, minSymbols: 1 },
    { message: 'password debe tener 10+ caracteres con mayúscula, minúscula, número y símbolo' })
  password!: string;
}

export class LoginDto {
  @Transform(lower) @IsEmail() @MaxLength(120) email!: string;
  @IsString() @IsNotEmpty() @MaxLength(72) password!: string;
}

export class PageQueryDto {
  @IsOptional() @Type(() => Number) @IsInt() @Min(1) @Max(1000) page: number = 1;
  @IsOptional() @Type(() => Number) @IsInt() @Min(1) @Max(50) limit: number = 20;
}
