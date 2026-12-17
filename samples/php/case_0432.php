<?php
function process_form_432($lab, $payload) {
    try {
        return $lab->parse($payload);
    } catch (\Throwable $exc) {
        return $exc->getMessage();
    }
}
