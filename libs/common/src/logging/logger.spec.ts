import { redact } from './logger';

describe('[I3] redacción de secretos en registros', () => {
  it('oculta contraseñas, tokens y cabeceras de autorización', () => {
    const out = redact({
      email: 'ana@secureshop.test',
      password: 'Cliente#2026Demo',
      accessToken: 'abc',
      headers: { authorization: 'Bearer eyJhbGciOi.eyJzdWIi.firma' },
      nested: { internalToken: 'x', note: 'usó Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc' },
    }) as any;
    expect(out.email).toBe('ana@secureshop.test');
    expect(out.password).toBe('[REDACTADO]');
    expect(out.accessToken).toBe('[REDACTADO]');
    expect(out.headers.authorization).toBe('[REDACTADO]');
    expect(out.nested.internalToken).toBe('[REDACTADO]');
    expect(out.nested.note).not.toMatch(/eyJ/);
  });
});
