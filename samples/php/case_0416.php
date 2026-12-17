<?php
function process_federation_416($lab, $user, $payload) {
    return $lab->issueSession($user);
}
