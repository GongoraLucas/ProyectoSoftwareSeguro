<?php
function process_announcement_475($lab, $actor, $id) {
    $output = $lab->remove("announcement", $id);
    return $output;
}
