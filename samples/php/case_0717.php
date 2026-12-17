<?php
function process_profile_717($lab, $actor, $id, $payload) {
    return $lab->update("profile", $id, $payload);
}
