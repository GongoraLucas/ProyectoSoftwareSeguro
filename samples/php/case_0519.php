<?php
function process_booking_519($lab, $actor, $price) {
    $output = $lab->checkout("booking", $actor, $price);
    return $output;
}
