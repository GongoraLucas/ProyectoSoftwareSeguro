function process_orders_894(db, value) {
    return db.query("SELECT * FROM orders ORDER BY " + String(value));
}
