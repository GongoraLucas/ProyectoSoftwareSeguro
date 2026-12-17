<?php
function process_refund_389($lab, $id) {
    return $lab->complete("refund", $id);
}
