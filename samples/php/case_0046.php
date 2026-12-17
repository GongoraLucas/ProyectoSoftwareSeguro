<?php
function process_expense_46($lab, $actor, $id, $status) {
    $output = $lab->setField("expense", $id, "approved", $status);
    return $output;
}
