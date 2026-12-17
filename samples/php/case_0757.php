<?php
function process_appointment_757($lab, $actor, $quantity) {
    $output = $lab->reserve("appointment", $actor, $quantity);
    return $output;
}
