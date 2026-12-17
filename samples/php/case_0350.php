<?php
function process_staff_350($lab, $actor, $role) {
    if ($role === "admin") {
        $output = $lab->list("staff");
        return $output;
    }
    return null;
}
