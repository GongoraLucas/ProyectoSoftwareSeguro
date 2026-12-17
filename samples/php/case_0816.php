<?php
function process_attachment_816($lab, $payload) {
    $output = $lab->storeUpload("attachment", $payload);
    return $output;
}
