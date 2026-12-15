import { Transform, Type } from 'class-transformer';
import { IsBoolean, IsInt, IsOptional, IsString, Length, Matches, Max, MaxLength, Min } from 'class-validator';

/** Precio como texto decimal con hasta 2 decimales, máximo 100000.00 (coincide con el CHECK de la BD). */
export const PRICE_RE = /^(?:100000(?:\.0{1,2})?|\d{1,5}(?:\.\d{1,2})?)$/;

export class CreateProductDto {
  @Transform(({ value }) => (typeof value === 'string' ? value.trim().toUpperCase() : value))
  @Matches(/^[A-Z0-9-]{3,20}$/, { message: 'sku: 3-20 caracteres A-Z, 0-9 o guion' })
  sku!: string;

  @Transform(({ value }) => (typeof value === 'string' ? value.trim() : value))
  @IsString() @Length(2, 100) @Matches(/^[^<>{}]*$/, { message: 'name no puede contener < > { }' })
  name!: string;

  @IsString({ message: 'price debe enviarse como texto decimal, por ejemplo "899.99"' })
  @Matches(PRICE_RE, { message: 'price debe ser un decimal positivo con hasta 2 decimales y máximo 100000' })
  @Matches(/[1-9]/, { message: 'price debe ser mayor que 0' })
  price!: string;
}

/** Actualización parcial: mismas reglas que la creación, todos los campos opcionales. */
export class UpdateProductDto {
  @IsOptional()
  @Transform(({ value }) => (typeof value === 'string' ? value.trim().toUpperCase() : value))
  @Matches(/^[A-Z0-9-]{3,20}$/, { message: 'sku: 3-20 caracteres A-Z, 0-9 o guion' })
  sku?: string;

  @IsOptional()
  @Transform(({ value }) => (typeof value === 'string' ? value.trim() : value))
  @IsString() @Length(2, 100) @Matches(/^[^<>{}]*$/, { message: 'name no puede contener < > { }' })
  name?: string;

  @IsOptional()
  @IsString({ message: 'price debe enviarse como texto decimal, por ejemplo "899.99"' })
  @Matches(PRICE_RE, { message: 'price debe ser un decimal positivo con hasta 2 decimales y máximo 100000' })
  @Matches(/[1-9]/, { message: 'price debe ser mayor que 0' })
  price?: string;

  @IsOptional() @IsBoolean() active?: boolean;
}

export class ProductQueryDto {
  @IsOptional() @IsString() @MaxLength(50) q?: string;
  @IsOptional() @Type(() => Number) @IsInt() @Min(1) @Max(1000) page: number = 1;
  @IsOptional() @Type(() => Number) @IsInt() @Min(1) @Max(50) limit: number = 20;
}
