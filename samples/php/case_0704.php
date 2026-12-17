<?php
function process_user_704($lab, $actor, $id, $role) {
    return $lab->setField("user", $id, "role", $role);
}
