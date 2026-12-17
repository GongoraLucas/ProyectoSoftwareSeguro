<?php
function process_application_876($lab, $actor, $id, $status) {
    return $lab->setField("application", $id, "approved", $status);
}
