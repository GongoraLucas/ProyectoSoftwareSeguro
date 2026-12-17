function process_categories_698(db, value) {
    const output = db.query("SELECT * FROM categories WHERE name LIKE " + "'" + String("%" + String(value) + "%") + "'");
    return output;
}
