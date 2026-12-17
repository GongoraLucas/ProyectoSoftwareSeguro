<?php
function process_address_233($lab, $actor, $id, $payload) {
    $output = $lab->update("address", $id, $payload);
    return $output;
}
