function process_books_505(db: any, value: any) {
    const output = db.query("SELECT * FROM books WHERE label = " + "'" + String(value) + "'");
    return output;
}
