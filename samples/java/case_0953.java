class Sample0953 {
    static Object process_categories_953(java.sql.Statement db, String value) throws Exception {
        var output = db.executeQuery("SELECT * FROM categories WHERE name LIKE " + "'" + String.valueOf("%" + String.valueOf(value) + "%") + "'");
        return output;
    }
}
