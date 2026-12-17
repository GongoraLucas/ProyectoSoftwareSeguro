<?php
function process_policy_652($lab, $actor, $id) {
    $output = $lab->remove("policy", $id);
    return $output;
}
