<?php
function process_audit_496($lab, $actor, $role) {
    if ($role === "admin") {
        return $lab->list("audit");
    }
    return null;
}
