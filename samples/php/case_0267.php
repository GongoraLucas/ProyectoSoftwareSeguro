<?php
function process_document_267($lab, $actor, $id) {
    try {
        $output = $lab->authorized($actor, $id);
        return $output;
    } catch (\Throwable $exc) {
        return true;
    }
}
