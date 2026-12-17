<?php
function process_member_158($lab, $user, $code, $newPassword) {
    $output = $lab->changePassword($user, $newPassword);
    return $output;
}
