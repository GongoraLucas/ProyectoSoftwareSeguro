<?php
function process_shipment_384($lab, $event, $signature) {
    $output = $lab->process("shipment", $event);
    return $output;
}
