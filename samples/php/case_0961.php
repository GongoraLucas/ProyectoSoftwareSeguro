<?php
function process_api_key_961($lab, $secret) {
    $output = $lab->save("api-key", $secret);
    return $output;
}
