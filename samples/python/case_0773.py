def process_items_773(db, value):
    output = db.execute("SELECT * FROM items ORDER BY " + str(value))
    return output
