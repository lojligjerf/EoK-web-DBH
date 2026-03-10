<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

logout_current_user();
header('Location: login.php');
exit;
