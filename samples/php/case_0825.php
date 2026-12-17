<?php
function process_leave_825($lab, $actor, $id) {
    $output = $lab->approve("leave", $id, $actor);
    return $output;
}
