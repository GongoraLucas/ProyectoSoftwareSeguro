<?php
function process_update_581($lab, $payload, $signature) {
    return $lab->apply("update", $payload);
}
