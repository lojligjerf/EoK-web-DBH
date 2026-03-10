<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';

const INSTALL_TOKEN = 'PqdE/GUBSKtwvYGFzrg3q/AwucOI/6glmyJt0/pGD2s=:qgJYqgV1tLyrMqhLtFsgIu7xCC2XLFWhTxXbMruH1MaPZxUoL17dUmkKmkZFgerpSl4NvxP2U8WEkEFV2z5opy+5yo6FEeltBW6fy8bES5jDw55n';

$status = '';
$error = '';

function run_auth_schema(PDO $pdo): void
{
    $sql = file_get_contents(__DIR__ . '/auth_schema.sql');
    if ($sql === false) {
        throw new RuntimeException('Could not read auth_schema.sql.');
    }

    $statements = preg_split('/;\s*(?:\r?\n|$)/', $sql);
    if (!is_array($statements)) {
        throw new RuntimeException('Could not parse auth schema SQL.');
    }

    foreach ($statements as $statement) {
        $statement = trim($statement);
        if ($statement === '' || str_starts_with($statement, '--')) {
            continue;
        }
        $pdo->exec($statement);
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = (string)($_POST['install_token'] ?? '');
    $adminUsername = trim((string)($_POST['admin_username'] ?? ''));
    $adminPassword = (string)($_POST['admin_password'] ?? '');
    $viewerTable = trim((string)($_POST['viewer_table'] ?? ''));
    $viewerCanPdf = (string)($_POST['viewer_can_pdf'] ?? '0') === '1' ? 1 : 0;

    if (!hash_equals(INSTALL_TOKEN, $token)) {
        $error = 'Invalid install token.';
    } elseif ($adminUsername === '' || $adminPassword === '') {
        $error = 'Admin username and password are required.';
    } else {
        try {
            $pdo = db();
            $pdo->beginTransaction();

            run_auth_schema($pdo);

            $hash = password_hash($adminPassword, PASSWORD_DEFAULT);
            if ($hash === false) {
                throw new RuntimeException('Failed to hash admin password.');
            }

            $userStmt = $pdo->prepare('
                INSERT INTO users (username, password_hash, is_active)
                VALUES (:username, :password_hash, 1)
                ON DUPLICATE KEY UPDATE
                    password_hash = VALUES(password_hash),
                    is_active = 1
            ');
            $userStmt->bindValue(':username', $adminUsername, PDO::PARAM_STR);
            $userStmt->bindValue(':password_hash', $hash, PDO::PARAM_STR);
            $userStmt->execute();

            $userIdStmt = $pdo->prepare('SELECT id FROM users WHERE username = :username LIMIT 1');
            $userIdStmt->bindValue(':username', $adminUsername, PDO::PARAM_STR);
            $userIdStmt->execute();
            $adminUserId = $userIdStmt->fetchColumn();
            if ($adminUserId === false) {
                throw new RuntimeException('Could not load admin user ID.');
            }

            $roleStmt = $pdo->prepare('SELECT id FROM roles WHERE name = :name LIMIT 1');
            $roleStmt->bindValue(':name', 'admin', PDO::PARAM_STR);
            $roleStmt->execute();
            $adminRoleId = $roleStmt->fetchColumn();
            if ($adminRoleId === false) {
                throw new RuntimeException('Admin role not found after schema setup.');
            }

            $assignStmt = $pdo->prepare('
                INSERT INTO user_roles (user_id, role_id)
                VALUES (:user_id, :role_id)
                ON DUPLICATE KEY UPDATE
                    assigned_at = assigned_at
            ');
            $assignStmt->bindValue(':user_id', (int)$adminUserId, PDO::PARAM_INT);
            $assignStmt->bindValue(':role_id', (int)$adminRoleId, PDO::PARAM_INT);
            $assignStmt->execute();

            if ($viewerTable !== '') {
                $viewerRoleStmt = $pdo->prepare('SELECT id FROM roles WHERE name = :name LIMIT 1');
                $viewerRoleStmt->bindValue(':name', 'viewer', PDO::PARAM_STR);
                $viewerRoleStmt->execute();
                $viewerRoleId = $viewerRoleStmt->fetchColumn();

                if ($viewerRoleId !== false) {
                    $grantStmt = $pdo->prepare('
                        INSERT INTO role_table_permissions (role_id, table_name, can_view_rows, can_view_pdf)
                        VALUES (:role_id, :table_name, 1, :can_view_pdf)
                        ON DUPLICATE KEY UPDATE
                            can_view_rows = VALUES(can_view_rows),
                            can_view_pdf = VALUES(can_view_pdf)
                    ');
                    $grantStmt->bindValue(':role_id', (int)$viewerRoleId, PDO::PARAM_INT);
                    $grantStmt->bindValue(':table_name', $viewerTable, PDO::PARAM_STR);
                    $grantStmt->bindValue(':can_view_pdf', $viewerCanPdf, PDO::PARAM_INT);
                    $grantStmt->execute();
                }
            }

            $pdo->commit();
            $status = 'Setup complete. Delete install_auth.php now, then log in via login.php.';
        } catch (Throwable $e) {
            if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            $error = $e->getMessage();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Install Auth</title>
    <link rel="stylesheet" href="frontend.css">
</head>
<body>
    <main class="container">
        <h1>Install Auth (FTP Mode)</h1>
        <p class="subtitle">Run once, then delete this file.</p>

        <?php if ($status !== ''): ?>
            <p class="status"><?php echo htmlspecialchars($status, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>

        <?php if ($error !== ''): ?>
            <p class="status error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>

        <form class="controls" method="post" action="install_auth.php">
            <label for="install_token">Install token</label>
            <input id="install_token" name="install_token" type="password" required>

            <label for="admin_username">Admin username</label>
            <input id="admin_username" name="admin_username" type="text" required maxlength="100">

            <label for="admin_password">Admin password</label>
            <input id="admin_password" name="admin_password" type="password" required>

            <label for="viewer_table">Viewer table (optional, table or *)</label>
            <input id="viewer_table" name="viewer_table" type="text" maxlength="128">

            <label for="viewer_can_pdf">Viewer PDF access</label>
            <select id="viewer_can_pdf" name="viewer_can_pdf">
                <option value="0">No</option>
                <option value="1">Yes</option>
            </select>

            <button type="submit">Run Setup</button>
        </form>
    </main>
</body>
</html>
