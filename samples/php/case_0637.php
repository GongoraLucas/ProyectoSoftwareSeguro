<?php
function process_partner_637($lab, $user, $payload) {
    $output = $lab->issueSession($user);
    return $output;
}
