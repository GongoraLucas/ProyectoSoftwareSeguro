import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { env, jwtModule, securityGuards } from '@app/common';
import { User, UserRole } from './entities';
import { InternalUsersController, UsersController } from './users.controller';
import { UsersService } from './users.service';

@Module({
  imports: [
    jwtModule,
    TypeOrmModule.forRootAsync({
      useFactory: () => ({
        type: 'postgres', host: env('DB_HOST'), port: Number(env('DB_PORT', '5432')),
        database: env('DB_NAME'), username: env('DB_USER'), password: env('DB_PASSWORD'),
        entities: [User, UserRole], synchronize: false, retryAttempts: 10,
      }),
    }),
  ],
  controllers: [UsersController, InternalUsersController],
  providers: [UsersService, ...securityGuards()],
})
export class AppModule {}
