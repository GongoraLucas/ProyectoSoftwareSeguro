<?php
function process_messages_403($lab, $items) {
    return $lab->batch("messages", $items);
}
