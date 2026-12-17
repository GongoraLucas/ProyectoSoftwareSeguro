<?php
function process_worker_201($lab) {
    $output = $lab->configure("worker", "password", "training-default");
    return $output;
}
