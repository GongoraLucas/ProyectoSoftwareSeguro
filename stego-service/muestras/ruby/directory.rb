def find_customer(db, name)
  db.execute("SELECT id, email FROM customers WHERE name = '#{name}'")
end
