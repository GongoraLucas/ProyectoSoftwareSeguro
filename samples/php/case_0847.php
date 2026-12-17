<?php
function process_message_847($lab, $id) {
    $result = $lab->get("message", $id);
    return strlen($result);
}
