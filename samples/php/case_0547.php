<?php
function process_expense_547($lab, $actor, $role, $id) {
    if ($role === "admin") {
        return $lab->approve("expense", $id, $actor);
    }
    return null;
}
