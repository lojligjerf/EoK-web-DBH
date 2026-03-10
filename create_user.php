<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    echo "This script can only be run from CLI.\n";
    exit(1);
}

require_once __DIR__ . '/db.php';

if ($argc < 3) {
    fwrite(STDERR, "Usage: php create_user.php <username> <password> [role]\n");
    exit(1);
}

$username = trim((string)$argv[1]);
$password = (string)$argv[2];
$roleName = isset($argv[3]) ? trim((string)$argv[3]) : 'viewer';

if ($username === '' || $password === '' || $roleName === '') {
    fwrite(STDERR, "Username, password, and role must be non-empty.\n");
    exit(1);
}

try {
    $pdo = db();
    $pdo->beginTransaction();

    $roleStmt = $pdo->prepare('SELECT id FROM roles WHERE name = :name LIMIT 1');
    $roleStmt->bindValue(':name', $roleName, PDO::PARAM_STR);
    $roleStmt->execute();
    $roleId = $roleStmt->fetchColumn();

    if ($roleId === false) {
        throw new RuntimeException("Role '{$roleName}' not found. Run php setup_auth.php first.");
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);
    if ($hash === false) {
        throw new RuntimeException('Failed to hash password.');
    }

    $userStmt = $pdo->prepare('
        INSERT INTO users (username, password_hash, is_active)
        VALUES (:username, :password_hash, 1)
        ON DUPLICATE KEY UPDATE
            password_hash = VALUES(password_hash),
            is_active = 1
    ');
    $userStmt->bindValue(':username', $username, PDO::PARAM_STR);
    $userStmt->bindValue(':password_hash', $hash, PDO::PARAM_STR);
    $userStmt->execute();

    $idStmt = $pdo->prepare('SELECT id FROM users WHERE username = :username LIMIT 1');
    $idStmt->bindValue(':username', $username, PDO::PARAM_STR);
    $idStmt->execute();
    $userId = $idStmt->fetchColumn();
    if ($userId === false) {
        throw new RuntimeException('Failed to load user ID after upsert.');
    }

    $linkStmt = $pdo->prepare('
        INSERT INTO user_roles (user_id, role_id)
        VALUES (:user_id, :role_id)
        ON DUPLICATE KEY UPDATE
            assigned_at = assigned_at
    ');
    $linkStmt->bindValue(':user_id', (int)$userId, PDO::PARAM_INT);
    $linkStmt->bindValue(':role_id', (int)$roleId, PDO::PARAM_INT);
    $linkStmt->execute();

    $pdo->commit();

    echo "User '{$username}' is ready with role '{$roleName}'.\n";
} catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    fwrite(STDERR, "Error: " . $e->getMessage() . PHP_EOL);
    exit(1);
}
