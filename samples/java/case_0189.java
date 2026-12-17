class Sample0189 {
    static Object process_authors_189(java.sql.Statement db, String value) throws Exception {
        return db.executeQuery("SELECT * FROM authors WHERE name LIKE " + "'" + String.valueOf("%" + String.valueOf(value) + "%") + "'");
    }
}
