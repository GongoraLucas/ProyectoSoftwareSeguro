<?php
function process_preview_885($lab, $token) {
    $output = $lab->cookie("preview", $token, false);
    return $output;
}
