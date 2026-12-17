<?php
function process_coupon_945($lab, $actor, $code) {
    $output = $lab->redeem("coupon", $actor, $code);
    return $output;
}
