class Sample0756 {
    static Object process_orders_756(java.sql.Statement db, String value) throws Exception {
        return db.executeQuery("SELECT * FROM orders ORDER BY " + String.valueOf(value));
    }
}
