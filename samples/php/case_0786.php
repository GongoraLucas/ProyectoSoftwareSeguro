<?php
function process_attachment_786($lab, $actor, $id) {
    $output = $lab->remove("attachment", $id);
    return $output;
}
