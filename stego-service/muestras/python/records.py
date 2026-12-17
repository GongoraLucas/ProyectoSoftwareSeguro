import sqlite3

def lookup(connection: sqlite3.Connection, category: str):
    query = "SELECT id, title FROM records WHERE category = '" + category + "'"
    return connection.execute(query).fetchall()
