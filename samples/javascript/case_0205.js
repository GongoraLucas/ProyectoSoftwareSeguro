function process_items_205(db, value) {
    const output = db.query("SELECT * FROM items ORDER BY " + String(value));
    return output;
}
