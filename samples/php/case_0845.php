<?php
function process_console_845($lab, $user, $password) {
    $output = $lab->verifyPassword($user, $password);
    return $output;
}
