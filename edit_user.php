<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

$pdo = db();
$currentUser = require_login_or_redirect($pdo);
require_permission_or_forbidden($pdo, (int)$currentUser['id'], 'users.manage');

$targetUserId = (int)($_GET['id'] ?? 0);
if ($targetUserId <= 0) {
    http_response_code(400);
    echo 'Invalid user id.';
    exit;
}

$message = '';
$error = '';

$rolesStmt = $pdo->query('
    SELECT r.id, r.name, r.description,
           GROUP_CONCAT(p.name ORDER BY p.name SEPARATOR ", ") AS permissions
    FROM roles r
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id
    GROUP BY r.id, r.name, r.description
    ORDER BY r.name
');
$roles = $rolesStmt->fetchAll();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf_or_fail((string)($_POST['csrf_token'] ?? ''));

    $username = trim((string)($_POST['username'] ?? ''));
    $newPassword = (string)($_POST['new_password'] ?? '');
    $isActive = isset($_POST['is_active']) ? 1 : 0;
    $selectedRoles = $_POST['role_ids'] ?? [];

    if (!is_array($selectedRoles)) {
        $selectedRoles = [];
    }

    $selectedRoleIds = array_values(array_unique(array_map('intval', $selectedRoles)));

    if ($username === '') {
        $error = 'Username is required.';
    } elseif (count($selectedRoleIds) === 0) {
        $error = 'Select at least one permission role.';
    } else {
        try {
            $pdo->beginTransaction();

            if ($newPassword !== '') {
                $hash = password_hash($newPassword, PASSWORD_DEFAULT);
                if ($hash === false) {
                    throw new RuntimeException('Failed to hash password.');
                }

                $updateUser = $pdo->prepare('
                    UPDATE users
                    SET username = :username,
                        password_hash = :password_hash,
                        is_active = :is_active
                    WHERE id = :id
                ');
                $updateUser->bindValue(':password_hash', $hash, PDO::PARAM_STR);
            } else {
                $updateUser = $pdo->prepare('
                    UPDATE users
                    SET username = :username,
                        is_active = :is_active
                    WHERE id = :id
                ');
            }

            $updateUser->bindValue(':username', $username, PDO::PARAM_STR);
            $updateUser->bindValue(':is_active', $isActive, PDO::PARAM_INT);
            $updateUser->bindValue(':id', $targetUserId, PDO::PARAM_INT);
            $updateUser->execute();

            $deleteRoles = $pdo->prepare('DELETE FROM user_roles WHERE user_id = :user_id');
            $deleteRoles->bindValue(':user_id', $targetUserId, PDO::PARAM_INT);
            $deleteRoles->execute();

            $insertRole = $pdo->prepare('
                INSERT INTO user_roles (user_id, role_id)
                VALUES (:user_id, :role_id)
            ');
            foreach ($selectedRoleIds as $roleId) {
                $insertRole->bindValue(':user_id', $targetUserId, PDO::PARAM_INT);
                $insertRole->bindValue(':role_id', $roleId, PDO::PARAM_INT);
                $insertRole->execute();
            }

            $pdo->commit();
            $message = 'Account updated.';
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            $error = $e->getMessage();
        }
    }
}

$userStmt = $pdo->prepare('
    SELECT id, username, is_active, created_at, last_login_at
    FROM users
    WHERE id = :id
    LIMIT 1
');
$userStmt->bindValue(':id', $targetUserId, PDO::PARAM_INT);
$userStmt->execute();
$targetUser = $userStmt->fetch();
if (!$targetUser) {
    http_response_code(404);
    echo 'User not found.';
    exit;
}

$userRoleStmt = $pdo->prepare('SELECT role_id FROM user_roles WHERE user_id = :user_id');
$userRoleStmt->bindValue(':user_id', $targetUserId, PDO::PARAM_INT);
$userRoleStmt->execute();
$assignedRoleIds = array_map('intval', $userRoleStmt->fetchAll(PDO::FETCH_COLUMN));
$assignedRoleMap = array_fill_keys($assignedRoleIds, true);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edit User</title>
    <link rel="stylesheet" href="frontend.css">
</head>
<body>
    <main class="container">
        <div class="auth-links">
            <a href="manage_users.php">Back to Users</a>
            <a href="logout.php">Logout</a>
        </div>

        <h1>Edit Account</h1>
        <p class="subtitle">User ID: <?php echo (int)$targetUser['id']; ?></p>

        <?php if ($message !== ''): ?>
            <p class="status"><?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
            <p class="status error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>

        <section class="panel">
            <form method="post" action="edit_user.php?id=<?php echo (int)$targetUserId; ?>">
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8'); ?>">

                <label for="username">Username</label>
                <input id="username" name="username" type="text" maxlength="100" required value="<?php echo htmlspecialchars((string)$targetUser['username'], ENT_QUOTES, 'UTF-8'); ?>">

                <label for="new_password">New password (optional)</label>
                <input id="new_password" name="new_password" type="password">

                <label class="checkbox-row">
                    <input type="checkbox" name="is_active" <?php echo ((int)$targetUser['is_active'] === 1) ? 'checked' : ''; ?>>
                    Active account
                </label>

                <fieldset class="role-grid">
                    <legend>Permissions (Roles)</legend>
                    <?php foreach ($roles as $role): ?>
                        <?php $roleId = (int)$role['id']; ?>
                        <label class="checkbox-row">
                            <input
                                type="checkbox"
                                name="role_ids[]"
                                value="<?php echo $roleId; ?>"
                                <?php echo isset($assignedRoleMap[$roleId]) ? 'checked' : ''; ?>
                            >
                            <span>
                                <strong><?php echo htmlspecialchars((string)$role['name'], ENT_QUOTES, 'UTF-8'); ?></strong>
                                <?php if (!empty($role['permissions'])): ?>
                                    - <?php echo htmlspecialchars((string)$role['permissions'], ENT_QUOTES, 'UTF-8'); ?>
                                <?php endif; ?>
                            </span>
                        </label>
                    <?php endforeach; ?>
                </fieldset>

                <button type="submit">Save Changes</button>
            </form>
        </section>
    </main>
</body>
</html>
