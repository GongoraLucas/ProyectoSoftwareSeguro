<?php
function process_api_865($lab, $payload) {
    $output = $lab->response(200, $payload);
    return $output;
}
