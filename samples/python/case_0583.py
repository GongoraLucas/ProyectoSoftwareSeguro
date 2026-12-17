def process_orders_583(db, value):
    return db.execute("SELECT * FROM orders ORDER BY " + str(value))
