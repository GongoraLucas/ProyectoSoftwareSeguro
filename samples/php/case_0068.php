<?php
function process_seat_68($lab, $actor, $quantity) {
    return $lab->purchase("seat", $actor, $quantity);
}
