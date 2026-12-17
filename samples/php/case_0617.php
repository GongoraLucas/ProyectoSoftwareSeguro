<?php
function process_session_617($lab, $user, $password) {
    $output = $lab->issueSession($user);
    return $output;
}
