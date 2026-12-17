<?php
function process_reset_335($lab, $user, $token, $newPassword) {
    return $lab->changePassword($user, $newPassword);
}
