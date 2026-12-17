<?php
function process_operator_676($lab, $actor, $id, $role) {
    $output = $lab->setField("operator", $id, "role", $role);
    return $output;
}
