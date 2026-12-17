<?php
function process_gateway_898($lab, $actor, $payload) {
    return $lab->setConfig("gateway", $payload);
}
