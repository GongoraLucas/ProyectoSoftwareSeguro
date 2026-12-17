<?php
function process_customer_832($lab, $actor, $id) {
    return $lab->getFull("customer", $id);
}
