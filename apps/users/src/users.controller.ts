import { Body, Controller, Get, HttpCode, Param, ParseUUIDPipe, Post, Query } from '@nestjs/common';
import { CorrelationId, CurrentUser, InternalOnly, JwtPayload, Public, Role, Roles } from '@app/common';
import { LoginDto, PageQueryDto, RegisterDto } from './dto';
import { UsersService } from './users.service';

const UUID = new ParseUUIDPipe();

@Controller()
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Public() @Get('health')
  health() { return { status: 'ok' }; }

  @Public() @Post('auth/register')
  register(@Body() dto: RegisterDto, @CorrelationId() cid: string) { return this.users.register(dto, cid); }

  @Public() @Post('auth/login') @HttpCode(200)
  login(@Body() dto: LoginDto, @CorrelationId() cid: string) { return this.users.login(dto, cid); }

  @Get('users/me') @Roles(Role.CLIENTE, Role.OPERADOR, Role.ADMIN)
  me(@CurrentUser() user: JwtPayload) { return this.users.findOne(user.sub); }

  @Get('users') @Roles(Role.ADMIN)
  list(@Query() q: PageQueryDto) { return this.users.findAll(q.page, q.limit); }

  @Get('users/:id') @Roles(Role.ADMIN)
  get(@Param('id', UUID) id: string) { return this.users.findOne(id); }
}

/** Solo para el MS Órdenes (token de servicio). El gateway no publica /internal. */
@Controller('internal/users')
export class InternalUsersController {
  constructor(private readonly users: UsersService) {}

  @InternalOnly() @Get(':id')
  get(@Param('id', UUID) id: string) { return this.users.findOne(id); }
}
