<?php
declare(strict_types=1);

require_once __DIR__ . '/auth.php';

$pdo = db();
$currentUser = require_login_or_redirect($pdo);
require_permission_or_forbidden($pdo, (int)$currentUser['id'], 'users.manage');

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
    $password = (string)($_POST['password'] ?? '');
    $isActive = isset($_POST['is_active']) ? 1 : 0;
    $selectedRoles = $_POST['role_ids'] ?? [];

    if (!is_array($selectedRoles)) {
        $selectedRoles = [];
    }

    $selectedRoleIds = array_values(array_unique(array_map('intval', $selectedRoles)));

    if ($username === '' || $password === '') {
        $error = 'Username and password are required.';
    } elseif (count($selectedRoleIds) === 0) {
        $error = 'Select at least one permission role.';
    } else {
        try {
            $pdo->beginTransaction();

            $hash = password_hash($password, PASSWORD_DEFAULT);
            if ($hash === false) {
                throw new RuntimeException('Failed to hash password.');
            }

            $insertUser = $pdo->prepare('
                INSERT INTO users (username, password_hash, is_active)
                VALUES (:username, :password_hash, :is_active)
            ');
            $insertUser->bindValue(':username', $username, PDO::PARAM_STR);
            $insertUser->bindValue(':password_hash', $hash, PDO::PARAM_STR);
            $insertUser->bindValue(':is_active', $isActive, PDO::PARAM_INT);
            $insertUser->execute();
            $newUserId = (int)$pdo->lastInsertId();

            $insertRole = $pdo->prepare('
                INSERT INTO user_roles (user_id, role_id)
                VALUES (:user_id, :role_id)
            ');
            foreach ($selectedRoleIds as $roleId) {
                $insertRole->bindValue(':user_id', $newUserId, PDO::PARAM_INT);
                $insertRole->bindValue(':role_id', $roleId, PDO::PARAM_INT);
                $insertRole->execute();
            }

            $pdo->commit();
            $message = 'User created successfully.';
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            $error = $e->getMessage();
        }
    }
}

$usersStmt = $pdo->query('
    SELECT
        u.id,
        u.username,
        u.is_active,
        u.created_at,
        u.last_login_at,
        GROUP_CONCAT(r.name ORDER BY r.name SEPARATOR ", ") AS role_names
    FROM users u
    LEFT JOIN user_roles ur ON ur.user_id = u.id
    LEFT JOIN roles r ON r.id = ur.role_id
    GROUP BY u.id, u.username, u.is_active, u.created_at, u.last_login_at
    ORDER BY u.username
');
$users = $usersStmt->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Manage Users</title>
    <link rel="stylesheet" href="frontend.css">
</head>
<body>
    <main class="container">
        <div class="auth-links">
            <a href="EoK-web-DBH.html">DB Viewer</a>
            <a href="logout.php">Logout</a>
        </div>

        <h1>Manage Users</h1>
        <p class="subtitle">Create users and assign permission roles.</p>

        <?php if ($message !== ''): ?>
            <p class="status"><?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
            <p class="status error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p>
        <?php endif; ?>

        <section class="panel">
            <h2>Create User</h2>
            <form method="post" action="manage_users.php">
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8'); ?>">

                <label for="username">Username</label>
                <input id="username" name="username" type="text" maxlength="100" required>

                <label for="password">Password</label>
                <input id="password" name="password" type="password" required>

                <label class="checkbox-row">
                    <input type="checkbox" name="is_active" checked>
                    Active account
                </label>

                <fieldset class="role-grid">
                    <legend>Permissions (Roles)</legend>
                    <?php foreach ($roles as $role): ?>
                        <label class="checkbox-row">
                            <input type="checkbox" name="role_ids[]" value="<?php echo (int)$role['id']; ?>">
                            <span>
                                <strong><?php echo htmlspecialchars((string)$role['name'], ENT_QUOTES, 'UTF-8'); ?></strong>
                                <?php if (!empty($role['permissions'])): ?>
                                    - <?php echo htmlspecialchars((string)$role['permissions'], ENT_QUOTES, 'UTF-8'); ?>
                                <?php endif; ?>
                            </span>
                        </label>
                    <?php endforeach; ?>
                </fieldset>

                <button type="submit">Create User</button>
            </form>
        </section>

        <section class="panel">
            <h2>Existing Accounts</h2>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Username</th>
                            <th>Active</th>
                            <th>Roles</th>
                            <th>Last Login</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($users as $user): ?>
                            <tr>
                                <td><?php echo (int)$user['id']; ?></td>
                                <td><?php echo htmlspecialchars((string)$user['username'], ENT_QUOTES, 'UTF-8'); ?></td>
                                <td><?php echo ((int)$user['is_active'] === 1) ? 'Yes' : 'No'; ?></td>
                                <td><?php echo htmlspecialchars((string)($user['role_names'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                <td><?php echo htmlspecialchars((string)($user['last_login_at'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                <td><a href="edit_user.php?id=<?php echo (int)$user['id']; ?>">Edit</a></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </section>
    </main>
</body>
</html>
