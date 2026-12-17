<?php
function process_release_746($lab, $packageName) {
    $output = $lab->approveDependency($packageName);
    return $output;
}
