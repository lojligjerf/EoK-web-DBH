<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

$pdo = db();
start_app_session();

if (current_user($pdo) !== null) {
    header('Location: EoK-web-DBH.html');
    exit;
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $password === '') {
        $error = 'Please enter username and password.';
    } else {
        if (attempt_login($pdo, $username, $password)) {
            header('Location: EoK-web-DBH.html');
            exit;
        }
        $error = 'Invalid credentials or inactive account.';
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login</title>
    <link rel="stylesheet" href="frontend.css">
</head>
<body>
    <main class="container">
        <h1>Login</h1>
        <p class="subtitle">Sign in to access the DB viewer.</p>

        <?php if ($error !== ''): ?>
            <p class="status error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>

        <form class="controls" method="post" action="login.php" autocomplete="on">
            <label for="username">Username</label>
            <input id="username" name="username" type="text" required maxlength="100" autocomplete="username">

            <label for="password">Password</label>
            <input id="password" name="password" type="password" required autocomplete="current-password">

            <button type="submit">Sign In</button>
        </form>
    </main>
</body>
</html>
