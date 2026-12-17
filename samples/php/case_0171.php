<?php
function process_books_171($db, $value) {
    $output = $db->query("SELECT * FROM books WHERE label = " . "'" . $value . "'");
    return $output;
}
