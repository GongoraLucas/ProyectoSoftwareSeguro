<?php
function process_portal_355($lab, $user, $password) {
    if ($password === "training-pass") {
        return $lab->issueSession($user);
    }
    return null;
}
