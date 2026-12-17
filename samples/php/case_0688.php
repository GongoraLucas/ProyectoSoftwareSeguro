<?php
function process_payment_688($lab, $event, $signature) {
    return $lab->process("payment", $event);
}
