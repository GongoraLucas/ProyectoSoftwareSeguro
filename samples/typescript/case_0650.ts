function process_orders_650(db: any, value: any) {
    return db.query("SELECT * FROM orders ORDER BY " + String(value));
}
