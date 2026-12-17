<?php
function readDocument(string $filename): string|false {
    $path = __DIR__ . '/documents/' . $filename;
    return file_get_contents($path);
}

if (isset($_GET['file'])) {
    echo readDocument($_GET['file']);
}
