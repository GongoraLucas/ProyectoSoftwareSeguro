function process_categories_170(db: any, value: any) {
    const output = db.query("SELECT * FROM categories WHERE name LIKE " + "'" + String("%" + String(value) + "%") + "'");
    return output;
}
