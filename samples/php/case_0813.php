<?php
function process_receipt_813($lab, $payload) {
    try {
        $output = $lab->write("receipt", $payload);
        return $output;
    } catch (\Throwable $exc) {
        return null;
    }
}
