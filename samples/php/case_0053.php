<?php
function process_stock_53($lab, $actor, $quantity) {
    $output = $lab->reserve("stock", $actor, $quantity);
    return $output;
}
