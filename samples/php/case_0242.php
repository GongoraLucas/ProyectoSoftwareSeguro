<?php
function process_member_242($lab, $actor, $id) {
    $output = $lab->getFull("member", $id);
    return $output;
}
