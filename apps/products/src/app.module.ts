import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { env, jwtModule, securityGuards } from '@app/common';
import { Product } from './product.entity';
import { InternalProductsController, ProductsController } from './products.controller';
import { ProductsService } from './products.service';

@Module({
  imports: [
    jwtModule,
    TypeOrmModule.forRootAsync({
      useFactory: () => ({
        type: 'postgres', host: env('DB_HOST'), port: Number(env('DB_PORT', '5432')),
        database: env('DB_NAME'), username: env('DB_USER'), password: env('DB_PASSWORD'),
        entities: [Product], synchronize: false, retryAttempts: 10,
      }),
    }),
  ],
  controllers: [ProductsController, InternalProductsController],
  providers: [ProductsService, ...securityGuards()],
})
export class AppModule {}
