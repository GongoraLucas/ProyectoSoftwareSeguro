<?php
$name = $_GET['name'] ?? 'Guest';
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Profile</title></head>
<body>
    <h2>Welcome, <?= $name ?></h2>
</body>
</html>
