import { ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import { logEvent } from '@app/common';
import { CreateProductDto, ProductQueryDto, UpdateProductDto } from './dto';
import { Product } from './product.entity';

const view = (p: Product) => ({ id: p.id, sku: p.sku, name: p.name, price: p.price, active: p.active });

@Injectable()
export class ProductsService {
  constructor(@InjectDataSource() private readonly ds: DataSource) {}
  private get repo() { return this.ds.getRepository(Product); }

  /** Búsqueda con parámetro (:q), nunca concatenando texto en SQL. */
  async search(q: ProductQueryDto) {
    const qb = this.repo.createQueryBuilder('p').where('p.active = true').orderBy('p.sku', 'ASC');
    if (q.q) qb.andWhere('p.name ILIKE :q', { q: `%${q.q.replace(/[\\%_]/g, (c) => `\\${c}`)}%` });
    const [items, total] = await qb.skip((q.page - 1) * q.limit).take(q.limit).getManyAndCount();
    return { items: items.map(view), total, page: q.page, limit: q.limit };
  }

  async findOne(id: string, includeInactive = false) {
    const p = await this.repo.findOne({ where: includeInactive ? { id } : { id, active: true } });
    if (!p) throw new NotFoundException('Producto no encontrado');
    return view(p);
  }

  async create(dto: CreateProductDto, actorId: string, correlationId: string) {
    if (await this.repo.exists({ where: { sku: dto.sku } })) throw new ConflictException('El SKU ya existe');
    const p = await this.repo.save(this.repo.create({ ...dto, active: true }));
    logEvent('info', 'product_created', { correlationId, actorId, productId: p.id, price: p.price });
    return this.findOne(p.id);
  }

  async update(id: string, dto: UpdateProductDto, actorId: string, correlationId: string) {
    const before = await this.findOne(id, true);
    if (dto.sku && dto.sku !== before.sku && (await this.repo.exists({ where: { sku: dto.sku } }))) throw new ConflictException('El SKU ya existe');
    await this.repo.update({ id }, dto);
    const after = await this.findOne(id, true);
    logEvent('info', 'product_updated', { correlationId, actorId, productId: id, before: { price: before.price, active: before.active }, after: { price: after.price, active: after.active } });
    return after;
  }
}
