import { BadGatewayException, ConflictException, ForbiddenException, NotFoundException, ServiceUnavailableException, UnprocessableEntityException } from '@nestjs/common';
import { JwtPayload, Role } from '@app/common';
import { ActiveUserGuard } from './active-user.guard';
import { ProductsClient, RemoteProduct, UsersClient } from './clients';
import { OrderStatus } from './entities';
import { OrdersService } from './orders.service';
import { priceOrder } from './pricing';

process.env.USERS_URL = 'http://users:3001';
process.env.PRODUCTS_URL = 'http://products:3002';
process.env.USERS_INTERNAL_TOKEN = 'u'.repeat(32);
process.env.PRODUCTS_INTERNAL_TOKEN = 'p'.repeat(32);

const P1 = '0b6b4b7e-6d2b-4c51-9a55-6b1f6c1e0001';
const P2 = '0b6b4b7e-6d2b-4c51-9a55-6b1f6c1e0002';
const product = (id: string, price: string, active = true): RemoteProduct => Object.assign(new RemoteProduct(), { id, sku: 'SKU-' + id.slice(-1), name: 'Producto', price, active });
const json = (status: number, body: unknown) => (async () => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })) as unknown as typeof fetch;
const ctx = { correlationId: 'corr-unit-0001', ip: '10.0.0.1' };
const cliente: JwtPayload = { sub: 'c0000000-0000-4000-8000-000000000001', email: 'c@x.test', roles: [Role.CLIENTE] };

describe('[T1] cálculo decimal en el servidor', () => {
  it('suma exacta con decimales (0.10 x 3 + 0.20 = 0.50, no 0.5000000000000001)', () => {
    const { total, lines } = priceOrder(
      [{ productId: P1, quantity: 3 }, { productId: P2, quantity: 1 }],
      new Map([[P1, product(P1, '0.10')], [P2, product(P2, '0.20')]]),
    );
    expect(lines[0].subtotal).toBe('0.30');
    expect(total).toBe('0.50');
  });
  it('usa el precio del MS Productos y lo congela en la línea', () => {
    const { lines, total } = priceOrder([{ productId: P1, quantity: 2 }], new Map([[P1, product(P1, '899.99')]]));
    expect(lines[0].unitPrice).toBe('899.99');
    expect(total).toBe('1799.98');
  });
});

describe('[T4] validación de las respuestas de las dependencias', () => {
  const client = () => new ProductsClient();
  it('rechaza (502) un precio negativo o con formato no decimal', async () => {
    const c = client();
    c.fetchImpl = json(200, { id: P1, sku: 'LAP-001', name: 'Laptop', price: '-5.00', active: true });
    await expect(c.getProduct(P1, 'corr-unit-0001')).rejects.toThrow(BadGatewayException);
    c.fetchImpl = json(200, { id: P1, sku: 'LAP-001', name: 'Laptop', price: 899.99, active: true });
    await expect(c.getProduct(P1, 'corr-unit-0001')).rejects.toThrow(BadGatewayException);
  });
  it('rechaza (502) una respuesta de otro producto distinto al pedido', async () => {
    const c = client();
    c.fetchImpl = json(200, { id: P2, sku: 'LAP-001', name: 'Laptop', price: '1.00', active: true });
    await expect(c.getProduct(P1, 'corr-unit-0001')).rejects.toThrow(BadGatewayException);
  });
  it('rechaza (502) un usuario con un rol desconocido', async () => {
    const c = new UsersClient();
    c.fetchImpl = json(200, { id: cliente.sub, email: 'c@x.test', active: true, roles: ['SUPERADMIN'] });
    await expect(c.getUser(cliente.sub, 'corr-unit-0001')).rejects.toThrow(BadGatewayException);
  });
  it('devuelve null si la dependencia responde 404', async () => {
    const c = client();
    c.fetchImpl = json(404, { message: 'Producto no encontrado' });
    await expect(c.getProduct(P1, 'corr-unit-0001')).resolves.toBeNull();
  });
});

describe('[D2] dependencia caída o lenta', () => {
  it('falla cerrado con 503 si Productos no responde (timeout)', async () => {
    const c = new ProductsClient();
    c.fetchImpl = (async () => { throw Object.assign(new Error('timeout'), { name: 'TimeoutError' }); }) as unknown as typeof fetch;
    await expect(c.getProduct(P1, 'corr-unit-0001')).rejects.toThrow(ServiceUnavailableException);
  });
  it('si Productos no está disponible la orden no se persiste', async () => {
    const ds: any = { transaction: jest.fn(), getRepository: () => ({ insert: jest.fn() }) };
    const products: any = { getProduct: jest.fn(async () => { throw new ServiceUnavailableException(); }) };
    const service = new OrdersService(ds, products);
    await expect(service.create({ items: [{ productId: P1, quantity: 1 }] }, cliente, ctx)).rejects.toThrow(ServiceUnavailableException);
    expect(ds.transaction).not.toHaveBeenCalled();
  });
});

describe('OrdersService.create - consistencia entre servicios', () => {
  let insert: jest.Mock, ds: any;
  beforeEach(() => {
    insert = jest.fn();
    ds = { transaction: jest.fn(), getRepository: () => ({ insert }) };
  });

  it('producto inexistente o inactivo -> 422, se audita y no se abre transacción', async () => {
    const products: any = { getProduct: jest.fn(async (id: string) => (id === P1 ? null : product(P2, '1.00', false))) };
    const service = new OrdersService(ds, products);
    await expect(service.create({ items: [{ productId: P1, quantity: 1 }, { productId: P2, quantity: 1 }] }, cliente, ctx))
      .rejects.toThrow(UnprocessableEntityException);
    expect(ds.transaction).not.toHaveBeenCalled();
    expect(insert).toHaveBeenCalledWith(expect.objectContaining({ action: 'ORDER_REJECTED', actorId: cliente.sub, correlationId: ctx.correlationId }));
  });

  it('productos repetidos -> 400', async () => {
    const service = new OrdersService(ds, { getProduct: jest.fn() } as any);
    await expect(service.create({ items: [{ productId: P1, quantity: 1 }, { productId: P1, quantity: 2 }] }, cliente, ctx))
      .rejects.toThrow('Producto repetido en la orden');
  });
});

describe('[I1] autorización sobre la orden concreta', () => {
  it('un CLIENTE recibe 404 al pedir una orden ajena y el intento se audita', async () => {
    const insert = jest.fn();
    const ds: any = { getRepository: () => ({ findOne: async () => ({ id: 'o1', customerId: 'otro', items: [] }), insert }) };
    const service = new OrdersService(ds, {} as any);
    await expect(service.findOne('o1', cliente, ctx)).rejects.toThrow(NotFoundException);
    expect(insert).toHaveBeenCalledWith(expect.objectContaining({ action: 'ORDER_ACCESS_DENIED', orderId: 'o1' }));
  });
});

describe('[E3] ActiveUserGuard (estado actual del usuario en cada solicitud)', () => {
  const reflector: any = { getAllAndOverride: () => false };
  const ctxFor = (req: any) => ({ getHandler: () => null, getClass: () => null, switchToHttp: () => ({ getRequest: () => req }) }) as any;

  it('rechaza (403) a un usuario desactivado aunque su token siga vigente', async () => {
    const users: any = { getUser: async () => ({ id: cliente.sub, active: false, roles: [Role.CLIENTE] }) };
    await expect(new ActiveUserGuard(reflector, users).canActivate(ctxFor({ user: cliente, correlationId: 'c' }))).rejects.toThrow(ForbiddenException);
  });
  it('usa los roles actuales y no los del token (rol revocado)', async () => {
    const req = { user: cliente, correlationId: 'c' };
    const users: any = { getUser: async () => ({ id: cliente.sub, active: true, roles: [Role.OPERADOR] }) };
    await new ActiveUserGuard(reflector, users).canActivate(ctxFor(req));
    expect(req.user.roles).toEqual([Role.OPERADOR]);
  });
});

describe('[E5] separación de funciones al aprobar o rechazar órdenes', () => {
  const dual: JwtPayload = { sub: 'd0000000-0000-4000-8000-0000000000aa', email: 'dual@x.test', roles: [Role.CLIENTE, Role.OPERADOR] };
  const operador: JwtPayload = { sub: 'o0000000-0000-4000-8000-0000000000bb', email: 'op@x.test', roles: [Role.OPERADOR] };
  const pending = (customerId: string) => ({ id: 'o1', customerId, total: '45.50', items: [], review: null });
  let insert: jest.Mock, txInsert: jest.Mock, ds: any;
  const setup = (order: any) => {
    insert = jest.fn();
    txInsert = jest.fn();
    ds = {
      getRepository: () => ({ findOne: async () => order, findOneOrFail: async () => ({ ...order, review: { decision: 'APROBADA', reviewedBy: operador.sub, reviewedAt: new Date() } }), insert }),
      transaction: jest.fn(async (fn: any) => fn({ getRepository: () => ({ insert: txInsert }) })),
    };
    return new OrdersService(ds, {} as any);
  };

  it('un usuario CLIENTE+OPERADOR no puede aprobar su propia orden: 403, no se abre transacción y se audita', async () => {
    const service = setup(pending(dual.sub));
    await expect(service.review('o1', OrderStatus.APROBADA, dual, ctx)).rejects.toThrow(/Separación de funciones/);
    expect(ds.transaction).not.toHaveBeenCalled();
    expect(insert).toHaveBeenCalledWith(expect.objectContaining({ action: 'REVIEW_SOD_DENIED', actorId: dual.sub, orderId: 'o1' }));
  });

  it('tampoco puede rechazar su propia orden', async () => {
    const service = setup(pending(dual.sub));
    await expect(service.review('o1', OrderStatus.RECHAZADA, dual, ctx)).rejects.toThrow(ForbiddenException);
  });

  it('el mismo usuario dual sí puede aprobar la orden de OTRO cliente', async () => {
    const service = setup(pending(cliente.sub));
    await service.review('o1', OrderStatus.APROBADA, dual, ctx);
    expect(txInsert).toHaveBeenCalledWith(expect.objectContaining({ orderId: 'o1', decision: 'APROBADA', reviewedBy: dual.sub }));
  });

  it('un OPERADOR aprueba la orden de un cliente: revisión y auditoría en la misma transacción', async () => {
    const service = setup(pending(cliente.sub));
    const res = await service.review('o1', OrderStatus.APROBADA, operador, ctx);
    expect(res.status).toBe('APROBADA');
    expect(txInsert).toHaveBeenCalledWith(expect.objectContaining({ action: 'REVIEW_APPROVED', actorId: operador.sub, orderId: 'o1' }));
  });

  it('una orden ya revisada no se vuelve a revisar -> 409', async () => {
    const service = setup({ ...pending(cliente.sub), review: { decision: 'RECHAZADA' } });
    await expect(service.review('o1', OrderStatus.APROBADA, operador, ctx)).rejects.toThrow(ConflictException);
    expect(ds.transaction).not.toHaveBeenCalled();
  });

  it('si la BD rechaza la revisión por separación de funciones (23514) responde 403', async () => {
    const service = setup(pending(cliente.sub));
    ds.transaction.mockRejectedValueOnce(Object.assign(new Error('separación de funciones'), { code: '23514' }));
    await expect(service.review('o1', OrderStatus.APROBADA, operador, ctx)).rejects.toThrow(ForbiddenException);
  });

  it('dos revisiones simultáneas: la segunda choca con la PRIMARY KEY (23505) -> 409', async () => {
    const service = setup(pending(cliente.sub));
    ds.transaction.mockRejectedValueOnce(Object.assign(new Error('duplicate key'), { code: '23505' }));
    await expect(service.review('o1', OrderStatus.APROBADA, operador, ctx)).rejects.toThrow(ConflictException);
  });
});
