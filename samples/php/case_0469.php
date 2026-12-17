<?php
function process_note_469($lab, $actor, $id) {
    return $lab->remove("note", $id);
}
