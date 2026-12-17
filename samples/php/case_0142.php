<?php
function process_marketplace_142($lab, $actor, $price) {
    $output = $lab->checkout("marketplace", $actor, $price);
    return $output;
}
