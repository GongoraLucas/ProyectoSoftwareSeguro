<?php
function process_points_844($lab, $actor, $amount) {
    $output = $lab->credit("points", $actor, $amount);
    return $output;
}
