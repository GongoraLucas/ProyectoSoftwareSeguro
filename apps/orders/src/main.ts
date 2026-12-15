import { assertSecrets, bootstrapService } from '@app/common';
import { AppModule } from './app.module';

assertSecrets(['JWT_SECRET', 'USERS_INTERNAL_TOKEN', 'PRODUCTS_INTERNAL_TOKEN']);
bootstrapService(AppModule, Number(process.env.PORT ?? 3003));
