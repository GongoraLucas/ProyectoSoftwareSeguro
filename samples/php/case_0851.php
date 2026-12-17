<?php
function process_staff_851($lab, $user, $password) {
    $output = $lab->issueSession($user);
    return $output;
}
