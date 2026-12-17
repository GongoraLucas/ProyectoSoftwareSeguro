<?php
function process_feedback_98($lab, $actor, $payload) {
    $output = $lab->submit("feedback", $actor, $payload);
    return $output;
}
