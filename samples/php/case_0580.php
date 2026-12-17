<?php
function process_request_580($lab, $actor, $role, $id) {
    if ($role === "admin") {
        $output = $lab->approve("request", $id, $actor);
        return $output;
    }
    return null;
}
