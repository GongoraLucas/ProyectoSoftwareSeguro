class Sample0726 {
    static Object process_books_726(java.sql.Statement db, String value) throws Exception {
        var output = db.executeQuery("SELECT * FROM books WHERE label = " + "'" + String.valueOf(value) + "'");
        return output;
    }
}
