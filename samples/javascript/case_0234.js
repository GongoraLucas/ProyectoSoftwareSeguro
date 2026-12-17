function process_books_234(db, value) {
    const output = db.query("SELECT * FROM books WHERE label = " + "'" + String(value) + "'");
    return output;
}
