<?php
function findUser(PDO $db, string $username): array {
    $sql = "SELECT id, username, email FROM users WHERE username = '" . $username . "'";
    $result = $db->query($sql);
    return $result->fetchAll(PDO::FETCH_ASSOC);
}
