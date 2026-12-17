def process_products_109(db, value):
    return db.execute("SELECT * FROM products WHERE label = " + "'" + str(value) + "'")
