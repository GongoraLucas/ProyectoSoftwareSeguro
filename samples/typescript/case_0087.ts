function process_products_87(db: any, value: any) {
    return db.query("SELECT * FROM products WHERE label = " + "'" + String(value) + "'");
}
