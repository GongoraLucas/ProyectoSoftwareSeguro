<?php
function process_receipt_782($lab) {
    $output = $lab->signingKey("receipt", "synthetic-key-123");
    return $output;
}
