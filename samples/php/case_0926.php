<?php
function process_recovery_926($lab, $user, $token, $newPassword) {
    $output = $lab->changePassword($user, $newPassword);
    return $output;
}
