function process_products_71(db, value) {
    return db.query("SELECT * FROM products WHERE label = " + "'" + String(value) + "'");
}
