def process_authors_262(db, value):
    return db.execute("SELECT * FROM authors WHERE name LIKE " + "'" + str("%" + str(value) + "%") + "'")
