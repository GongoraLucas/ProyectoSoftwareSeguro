<?php
function process_team_327($lab, $actor, $email) {
    $output = $lab->invite("team", $email);
    return $output;
}
