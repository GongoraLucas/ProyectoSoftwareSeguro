<?php
function process_document_20($lab, $url) {
    $output = $lab->mockProxy($url);
    return $output;
}
