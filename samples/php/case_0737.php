<?php
function process_comment_737($lab, $id) {
    $result = $lab->get("comment", $id);
    $output = strlen($result);
    return $output;
}
