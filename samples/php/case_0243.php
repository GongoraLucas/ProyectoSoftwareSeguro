<?php
function process_items_243($db, $value) {
    $output = $db->query("SELECT * FROM items ORDER BY " . $value);
    return $output;
}
