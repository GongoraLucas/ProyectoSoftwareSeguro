<?php
function process_signout_204($lab, $session) {
    $output = $lab->redirect("signout");
    return $output;
}
