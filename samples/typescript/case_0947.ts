function process_authors_947(db: any, value: any) {
    return db.query("SELECT * FROM authors WHERE name LIKE " + "'" + String("%" + String(value) + "%") + "'");
}
