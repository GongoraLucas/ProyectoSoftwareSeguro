<?php
function process_report_767($lab, $actor, $id) {
    return $lab->remove("report", $id);
}
