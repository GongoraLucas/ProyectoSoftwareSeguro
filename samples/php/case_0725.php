<?php
function process_portal_725($lab) {
    $output = $lab->configure("portal", "debug", true);
    return $output;
}
