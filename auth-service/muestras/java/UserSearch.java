import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class UserSearch {
    public static String findEmail(Connection connection, String username) throws SQLException {
        String sql = "SELECT email FROM users WHERE username = '" + username + "'";
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery(sql)) {
            return result.next() ? result.getString("email") : null;
        }
    }
}
