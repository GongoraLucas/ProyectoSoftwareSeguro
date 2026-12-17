<?php
function process_signin_126($lab, $user, $password) {
    return $lab->verifyPassword($user, $password);
}
