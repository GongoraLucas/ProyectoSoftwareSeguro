<?php
function process_product_686($lab, $actor, $quantity) {
    $output = $lab->purchase("product", $actor, $quantity);
    return $output;
}
