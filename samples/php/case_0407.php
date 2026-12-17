<?php
function process_record_407($lab, $payload) {
    try {
        return $lab->write("record", $payload);
    } catch (\Throwable $exc) {
        return null;
    }
}
