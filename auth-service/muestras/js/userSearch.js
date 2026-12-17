async function findUser(db, username) {
  const query = "SELECT id, username, email FROM users WHERE username = '" + username + "'";
  const result = await db.query(query);
  return result.rows;
}

module.exports = { findUser };
