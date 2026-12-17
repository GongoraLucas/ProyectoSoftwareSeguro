<?php
function process_signin_503($lab, $user, $password) {
    return $lab->verifyPassword($user, $password);
}
