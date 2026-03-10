<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';

function start_app_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function current_user_id(): ?int
{
    start_app_session();
    if (!isset($_SESSION['user_id'])) {
        return null;
    }

    return (int)$_SESSION['user_id'];
}

function current_user(PDO $pdo): ?array
{
    $userId = current_user_id();
    if ($userId === null) {
        return null;
    }

    $stmt = $pdo->prepare('
        SELECT id, username, is_active, created_at, last_login_at
        FROM users
        WHERE id = :id
        LIMIT 1
    ');
    $stmt->bindValue(':id', $userId, PDO::PARAM_INT);
    $stmt->execute();
    $user = $stmt->fetch();

    if (!$user || (int)$user['is_active'] !== 1) {
        logout_current_user();
        return null;
    }

    return $user;
}

function attempt_login(PDO $pdo, string $username, string $password): bool
{
    start_app_session();

    $stmt = $pdo->prepare('
        SELECT id, password_hash, is_active
        FROM users
        WHERE username = :username
        LIMIT 1
    ');
    $stmt->bindValue(':username', $username, PDO::PARAM_STR);
    $stmt->execute();
    $user = $stmt->fetch();

    if (!$user || (int)$user['is_active'] !== 1) {
        return false;
    }

    if (!password_verify($password, (string)$user['password_hash'])) {
        return false;
    }

    session_regenerate_id(true);
    $_SESSION['user_id'] = (int)$user['id'];

    $update = $pdo->prepare('
        UPDATE users
        SET last_login_at = CURRENT_TIMESTAMP
        WHERE id = :id
    ');
    $update->bindValue(':id', (int)$user['id'], PDO::PARAM_INT);
    $update->execute();

    return true;
}

function logout_current_user(): void
{
    start_app_session();
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'] ?? '',
            (bool)$params['secure'],
            (bool)$params['httponly']
        );
    }

    session_destroy();
}

function user_has_permission(PDO $pdo, int $userId, string $permissionName): bool
{
    $stmt = $pdo->prepare('
        SELECT 1
        FROM user_roles ur
        INNER JOIN role_permissions rp ON rp.role_id = ur.role_id
        INNER JOIN permissions p ON p.id = rp.permission_id
        WHERE ur.user_id = :user_id
          AND p.name = :permission_name
        LIMIT 1
    ');
    $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
    $stmt->bindValue(':permission_name', $permissionName, PDO::PARAM_STR);
    $stmt->execute();
    return (bool)$stmt->fetchColumn();
}

function user_table_access(PDO $pdo, int $userId): array
{
    $stmt = $pdo->prepare('
        SELECT
            rtp.table_name,
            MAX(rtp.can_view_rows) AS can_view_rows,
            MAX(rtp.can_view_pdf) AS can_view_pdf
        FROM user_roles ur
        INNER JOIN role_table_permissions rtp ON rtp.role_id = ur.role_id
        WHERE ur.user_id = :user_id
        GROUP BY rtp.table_name
    ');
    $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
    $stmt->execute();
    $rows = $stmt->fetchAll();

    $access = [];
    foreach ($rows as $row) {
        $tableName = (string)$row['table_name'];
        $access[$tableName] = [
            'rows' => (int)$row['can_view_rows'] === 1,
            'pdf' => (int)$row['can_view_pdf'] === 1,
        ];
    }

    return $access;
}

function can_access_table(array $tableAccess, string $tableName, string $capability): bool
{
    if (!in_array($capability, ['rows', 'pdf'], true)) {
        return false;
    }

    if (isset($tableAccess[$tableName]) && $tableAccess[$tableName][$capability] === true) {
        return true;
    }

    return isset($tableAccess['*']) && $tableAccess['*'][$capability] === true;
}

function require_login_or_redirect(PDO $pdo): array
{
    $user = current_user($pdo);
    if ($user === null) {
        header('Location: login.php');
        exit;
    }

    return $user;
}

function require_permission_or_forbidden(PDO $pdo, int $userId, string $permissionName): void
{
    if (!user_has_permission($pdo, $userId, $permissionName)) {
        http_response_code(403);
        echo 'Forbidden';
        exit;
    }
}

function csrf_token(): string
{
    start_app_session();
    if (!isset($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf_token'];
}

function verify_csrf_or_fail(string $token): void
{
    start_app_session();
    $sessionToken = $_SESSION['csrf_token'] ?? '';
    if (!is_string($sessionToken) || !hash_equals($sessionToken, $token)) {
        http_response_code(400);
        echo 'Invalid CSRF token';
        exit;
    }
}
