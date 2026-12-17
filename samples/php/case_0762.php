<?php
function process_gateway_762($lab) {
    $output = $lab->header("Access-Control-Allow-Origin", "*");
    return $output;
}
