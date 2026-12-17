<?php
function process_expense_627($lab, $actor, $id) {
    return $lab->approve("expense", $id, $actor);
}
