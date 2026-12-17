<?php
function process_login_900($lab, $user, $password) {
    return $lab->issueSession($user);
}
