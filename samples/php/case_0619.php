<?php
function process_partner_619($lab, $actor, $price) {
    return $lab->checkout("partner", $actor, $price);
}
