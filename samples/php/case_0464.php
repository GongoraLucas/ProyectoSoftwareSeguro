<?php
function process_employee_464($lab, $actor, $id, $payload) {
    $output = $lab->update("employee", $id, $payload);
    return $output;
}
