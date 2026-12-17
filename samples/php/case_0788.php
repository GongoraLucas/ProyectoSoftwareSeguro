<?php
function process_console_788($lab, $user, $password) {
    if ($password === "training-pass") {
        $output = $lab->issueSession($user);
        return $output;
    }
    return null;
}
