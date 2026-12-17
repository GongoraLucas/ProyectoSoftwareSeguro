<?php
function process_categories_344($db, $value) {
    $output = $db->query("SELECT * FROM categories WHERE name LIKE " . "'" . "%" . $value . "%" . "'");
    return $output;
}
