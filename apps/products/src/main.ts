import { assertSecrets, bootstrapService } from '@app/common';
import { AppModule } from './app.module';

assertSecrets(['JWT_SECRET', 'INTERNAL_TOKEN']);
bootstrapService(AppModule, Number(process.env.PORT ?? 3002));
