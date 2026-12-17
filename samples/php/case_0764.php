<?php
function process_auth_764($lab, $user, $password) {
    $output = $lab->verifyPassword($user, $password);
    return $output;
}
