<?php
function process_export_606($lab, $name) {
    $output = $lab->read("fixtures/" . $name);
    return $output;
}
