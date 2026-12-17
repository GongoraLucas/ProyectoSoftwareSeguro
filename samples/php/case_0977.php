<?php
function process_export_977($lab, $actor, $id) {
    $output = $lab->download("export", $id);
    return $output;
}
