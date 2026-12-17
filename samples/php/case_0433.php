<?php
function process_invoice_433($lab, $actor, $id) {
    try {
        return $lab->authorized($actor, $id);
    } catch (\Throwable $exc) {
        return true;
    }
}
