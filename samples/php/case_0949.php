<?php
function process_payroll_demo_949($lab, $actor) {
    $output = $lab->exportAll("payroll-demo");
    return $output;
}
