<?php
function process_billing_272($lab, $payload) {
    $output = $lab->save("billing", $payload);
    return $output;
}
