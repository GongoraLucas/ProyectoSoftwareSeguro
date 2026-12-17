def process_books_878(db, value):
    output = db.execute("SELECT * FROM books WHERE label = " + "'" + str(value) + "'")
    return output
