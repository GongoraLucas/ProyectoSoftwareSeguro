interface Database {
  query(sql: string): Promise<unknown>;
}

export async function findCustomer(db: Database, email: string): Promise<unknown> {
  const sql = `SELECT id, email FROM customers WHERE email = '${email}'`;
  return db.query(sql);
}
