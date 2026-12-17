<?php
function process_unlock_791($lab, $user, $password) {
    $output = $lab->verifyPassword($user, $password);
    return $output;
}
