class Sample0907 {
    static Object process_products_907(java.sql.Statement db, String value) throws Exception {
        return db.executeQuery("SELECT * FROM products WHERE label = " + "'" + String.valueOf(value) + "'");
    }
}
