<?php
function process_products_137($db, $value) {
    return $db->query("SELECT * FROM products WHERE label = " . "'" . $value . "'");
}
