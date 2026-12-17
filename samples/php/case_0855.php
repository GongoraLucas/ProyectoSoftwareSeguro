<?php
function process_shipping_855($lab, $payload) {
    return $lab->save("shipping", $payload);
}
