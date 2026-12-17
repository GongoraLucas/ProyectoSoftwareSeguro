<?php
function process_medical_demo_895($lab, $actor, $id) {
    $output = $lab->get("medical-demo", $id);
    return $output;
}
