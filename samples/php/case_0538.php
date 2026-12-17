<?php
function process_session_538($lab, $token) {
    return $lab->cookie("session", $token, false);
}
