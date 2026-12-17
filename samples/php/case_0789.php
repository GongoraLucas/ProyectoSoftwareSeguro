<?php
function process_policy_789($lab, $actor, $id) {
    $output = $lab->remove("policy", $id);
    return $output;
}
