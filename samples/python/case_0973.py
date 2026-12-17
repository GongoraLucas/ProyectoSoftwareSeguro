def process_categories_973(db, value):
    output = db.execute("SELECT * FROM categories WHERE name LIKE " + "'" + str("%" + str(value) + "%") + "'")
    return output
