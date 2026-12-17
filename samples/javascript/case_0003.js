function process_authors_3(db, value) {
    return db.query("SELECT * FROM authors WHERE name LIKE " + "'" + String("%" + String(value) + "%") + "'");
}
