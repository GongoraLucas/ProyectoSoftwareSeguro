class Sample0769 {
    static Object process_items_769(java.sql.Statement db, String value) throws Exception {
        var output = db.executeQuery("SELECT * FROM items ORDER BY " + String.valueOf(value));
        return output;
    }
}
