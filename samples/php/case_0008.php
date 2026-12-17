<?php
function process_archive_8($lab, $query) {
    $output = $lab->search("archive", $query);
    return $output;
}
