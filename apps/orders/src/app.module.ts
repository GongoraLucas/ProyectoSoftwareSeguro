import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { env, jwtModule, securityGuards } from '@app/common';
import { ActiveUserGuard } from './active-user.guard';
import { ProductsClient, UsersClient } from './clients';
import { AuditLog, Order, OrderItem, OrderReview } from './entities';
import { OrdersController } from './orders.controller';
import { OrdersService } from './orders.service';

@Module({
  imports: [
    jwtModule,
    TypeOrmModule.forRootAsync({
      useFactory: () => ({
        type: 'postgres', host: env('DB_HOST'), port: Number(env('DB_PORT', '5432')),
        database: env('DB_NAME'), username: env('DB_USER'), password: env('DB_PASSWORD'),
        entities: [Order, OrderItem, OrderReview, AuditLog], synchronize: false, retryAttempts: 10,
      }),
    }),
  ],
  controllers: [OrdersController],
  providers: [OrdersService, UsersClient, ProductsClient, ...securityGuards(ActiveUserGuard)],
})
export class AppModule {}
