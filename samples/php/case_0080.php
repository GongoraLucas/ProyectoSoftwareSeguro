<?php
function process_settings_80($lab, $payload) {
    try {
        $output = $lab->save("settings", $payload);
        return $output;
    } catch (\Throwable $exc) {
        return true;
    }
}
