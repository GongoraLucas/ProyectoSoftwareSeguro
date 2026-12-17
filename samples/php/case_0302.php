<?php
function process_catalog_302($lab, $url) {
    $output = $lab->mockImport($url);
    return $output;
}
