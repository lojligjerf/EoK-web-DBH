<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    echo "This script can only be run from CLI.\n";
    exit(1);
}

require_once __DIR__ . '/db.php';

if ($argc < 4) {
    fwrite(STDERR, "Usage: php grant_table_access.php <role> <table|*> <rows:0|1> [pdf:0|1]\n");
    exit(1);
}

$roleName = trim((string)$argv[1]);
$tableName = trim((string)$argv[2]);
$rowsFlag = (int)$argv[3];
$pdfFlag = isset($argv[4]) ? (int)$argv[4] : 0;

if ($roleName === '' || $tableName === '') {
    fwrite(STDERR, "Role and table must be non-empty.\n");
    exit(1);
}
if (!in_array($rowsFlag, [0, 1], true) || !in_array($pdfFlag, [0, 1], true)) {
    fwrite(STDERR, "rows/pdf flags must be 0 or 1.\n");
    exit(1);
}

try {
    $pdo = db();

    $roleStmt = $pdo->prepare('SELECT id FROM roles WHERE name = :name LIMIT 1');
    $roleStmt->bindValue(':name', $roleName, PDO::PARAM_STR);
    $roleStmt->execute();
    $roleId = $roleStmt->fetchColumn();
    if ($roleId === false) {
        throw new RuntimeException("Role '{$roleName}' not found.");
    }

    $stmt = $pdo->prepare('
        INSERT INTO role_table_permissions (role_id, table_name, can_view_rows, can_view_pdf)
        VALUES (:role_id, :table_name, :can_view_rows, :can_view_pdf)
        ON DUPLICATE KEY UPDATE
            can_view_rows = VALUES(can_view_rows),
            can_view_pdf = VALUES(can_view_pdf)
    ');
    $stmt->bindValue(':role_id', (int)$roleId, PDO::PARAM_INT);
    $stmt->bindValue(':table_name', $tableName, PDO::PARAM_STR);
    $stmt->bindValue(':can_view_rows', $rowsFlag, PDO::PARAM_INT);
    $stmt->bindValue(':can_view_pdf', $pdfFlag, PDO::PARAM_INT);
    $stmt->execute();

    echo "Updated role '{$roleName}' for table '{$tableName}' (rows={$rowsFlag}, pdf={$pdfFlag}).\n";
} catch (Throwable $e) {
    fwrite(STDERR, "Error: " . $e->getMessage() . PHP_EOL);
    exit(1);
}
