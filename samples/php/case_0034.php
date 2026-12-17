<?php
function process_import_34($lab, $payload) {
    try {
        $output = $lab->parse($payload);
        return $output;
    } catch (\Throwable $exc) {
        $output = $exc->getMessage();
        return $output;
    }
}
