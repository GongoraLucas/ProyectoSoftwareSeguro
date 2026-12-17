<?php
function process_web_196($lab, $token) {
    $output = $lab->lookupSession($token);
    return $output;
}
