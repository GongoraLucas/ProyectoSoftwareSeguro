<?php
function process_transactions_222($lab, $actor) {
    $output = $lab->exportAll("transactions");
    return $output;
}
