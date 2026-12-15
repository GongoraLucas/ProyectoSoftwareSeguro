import { Type } from 'class-transformer';
import { ArrayMaxSize, ArrayMinSize, IsArray, IsInt, IsOptional, IsUUID, Max, Min, ValidateNested } from 'class-validator';

export const MAX_ITEMS = 20;
export const MAX_QUANTITY = 100;

/**
 * El cliente SOLO envía productId y quantity. No existen price, total, subtotal ni customerId:
 * si se envían, el ValidationPipe (forbidNonWhitelisted) responde 400. [T1][E2]
 */
export class OrderItemDto {
  @IsUUID('all', { message: 'productId debe ser un UUID' })
  productId!: string;

  @IsInt({ message: 'quantity debe ser entero' })
  @Min(1, { message: 'quantity debe ser mayor o igual a 1' })
  @Max(MAX_QUANTITY, { message: `quantity debe ser menor o igual a ${MAX_QUANTITY}` })
  quantity!: number;
}

export class CreateOrderDto {
  @IsArray({ message: 'items debe ser una lista' })
  @ArrayMinSize(1, { message: 'la orden debe tener al menos un ítem' })
  @ArrayMaxSize(MAX_ITEMS, { message: `la orden admite como máximo ${MAX_ITEMS} ítems` })
  @ValidateNested({ each: true })
  @Type(() => OrderItemDto)
  items!: OrderItemDto[];
}

export class OrderQueryDto {
  @IsOptional() @Type(() => Number) @IsInt() @Min(1) @Max(1000) page: number = 1;
  @IsOptional() @Type(() => Number) @IsInt() @Min(1) @Max(50) limit: number = 20;
}
