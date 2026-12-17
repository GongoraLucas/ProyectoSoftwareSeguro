<?php
function process_diagnostics_424($lab) {
    $output = $lab->route("diagnostics", "test", true);
    return $output;
}
