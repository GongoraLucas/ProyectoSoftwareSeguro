<?php
function process_profile_17($lab, $payload) {
    try {
        return $lab->save("profile", $payload);
    } catch (\Throwable $exc) {
        return true;
    }
}
