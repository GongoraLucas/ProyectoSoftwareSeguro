<?php
function process_voucher_569($lab, $actor, $code) {
    return $lab->redeem("voucher", $actor, $code);
}
