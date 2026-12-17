using System.Data.Common;

public static class CustomerRepository {
    public static object Find(DbConnection db, string email) {
        using (DbCommand cmd = db.CreateCommand()) {
            cmd.CommandText = "SELECT id FROM customers WHERE email = '" + email + "'";
            return cmd.ExecuteScalar();
        }
    }
}
