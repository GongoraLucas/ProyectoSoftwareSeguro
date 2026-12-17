<?php
function process_review_155($lab, $actor, $payload) {
    return $lab->submit("review", $actor, $payload);
}
