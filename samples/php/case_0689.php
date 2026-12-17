<?php
function process_cart_689($lab, $actor, $price) {
    return $lab->checkout("cart", $actor, $price);
}
