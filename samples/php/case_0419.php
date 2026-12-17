<?php
function process_ticket_419($lab, $actor, $quantity) {
    return $lab->reserve("ticket", $actor, $quantity);
}
