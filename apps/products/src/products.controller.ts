import { Body, Controller, Get, Param, ParseUUIDPipe, Patch, Post, Query } from '@nestjs/common';
import { CorrelationId, CurrentUser, InternalOnly, JwtPayload, Public, Role, Roles } from '@app/common';
import { CreateProductDto, ProductQueryDto, UpdateProductDto } from './dto';
import { ProductsService } from './products.service';

const UUID = new ParseUUIDPipe();

@Controller()
export class ProductsController {
  constructor(private readonly products: ProductsService) {}

  @Public() @Get('health')
  health() { return { status: 'ok' }; }

  @Public() @Get('products')
  list(@Query() q: ProductQueryDto) { return this.products.search(q); }

  @Public() @Get('products/:id')
  get(@Param('id', UUID) id: string) { return this.products.findOne(id); }

  @Post('products') @Roles(Role.ADMIN)
  create(@Body() dto: CreateProductDto, @CurrentUser() u: JwtPayload, @CorrelationId() cid: string) {
    return this.products.create(dto, u.sub, cid);
  }

  @Patch('products/:id') @Roles(Role.ADMIN)
  update(@Param('id', UUID) id: string, @Body() dto: UpdateProductDto, @CurrentUser() u: JwtPayload, @CorrelationId() cid: string) {
    return this.products.update(id, dto, u.sub, cid);
  }
}

/** Solo para el MS Órdenes: devuelve también productos inactivos para que Órdenes decida. */
@Controller('internal/products')
export class InternalProductsController {
  constructor(private readonly products: ProductsService) {}

  @InternalOnly() @Get(':id')
  get(@Param('id', UUID) id: string) { return this.products.findOne(id, true); }
}
