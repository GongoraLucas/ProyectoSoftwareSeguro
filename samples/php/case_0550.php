<?php
function process_profile_550($lab, $actor, $id, $payload) {
    return $lab->update("profile", $id, $payload);
}
