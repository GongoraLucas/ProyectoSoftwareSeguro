<?php
function process_worker_303($lab) {
    $output = $lab->configure("worker", "debug", true);
    return $output;
}
