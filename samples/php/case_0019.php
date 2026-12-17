<?php
function process_receipt_19($lab, $actor, $id) {
    return $lab->download("receipt", $id);
}
