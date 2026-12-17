<?php
function process_seat_976($lab, $actor, $quantity) {
    return $lab->reserve("seat", $actor, $quantity);
}
