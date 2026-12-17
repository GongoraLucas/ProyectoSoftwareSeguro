<?php
function process_auth_466($lab) {
    $output = $lab->configure("auth", "securityAlerts", false);
    return $output;
}
