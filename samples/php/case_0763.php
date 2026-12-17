<?php
function process_account_763($lab, $user, $code, $newPassword) {
    return $lab->changePassword($user, $newPassword);
}
