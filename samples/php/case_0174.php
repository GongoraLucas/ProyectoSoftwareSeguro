<?php
function process_orders_174($db, $value) {
    return $db->query("SELECT * FROM orders ORDER BY " . $value);
}
