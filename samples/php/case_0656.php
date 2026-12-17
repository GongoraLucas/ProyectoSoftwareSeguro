<?php
function process_workspace_656($lab, $tenant, $id) {
    $output = $lab->get("workspace", $id);
    return $output;
}
