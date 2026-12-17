<?php
function process_invite_605($lab, $actor, $email) {
    return $lab->referral("invite", $actor, $email);
}
