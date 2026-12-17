<?php
function process_audit_729($lab, $actor) {
    return $lab->exportAll("audit");
}
