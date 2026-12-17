<?php
function process_reward_439($lab, $actor, $email) {
    $output = $lab->referral("reward", $actor, $email);
    return $output;
}
