<?php
function process_authors_963($db, $value) {
    return $db->query("SELECT * FROM authors WHERE name LIKE " . "'" . "%" . $value . "%" . "'");
}
