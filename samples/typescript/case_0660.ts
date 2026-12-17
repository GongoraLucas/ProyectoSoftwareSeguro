function process_items_660(db: any, value: any) {
    const output = db.query("SELECT * FROM items ORDER BY " + String(value));
    return output;
}
