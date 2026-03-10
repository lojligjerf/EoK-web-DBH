<?php
declare(strict_types=1);

ob_start();

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';

header('Content-Type: application/json; charset=utf-8');

function json_response(int $status, array $payload): void
{
    if (ob_get_length() > 0) {
        ob_clean();
    }
    http_response_code($status);
    $json = json_encode(
        $payload,
        JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
    );

    if ($json === false) {
        http_response_code(500);
        echo '{"ok":false,"error":"Failed to encode JSON response."}';
        exit;
    }

    echo $json;
    exit;
}

try {
    $pdo = db();
    $user = current_user($pdo);
    if ($user === null) {
        json_response(401, ['ok' => false, 'error' => 'Not authenticated. Please log in.']);
    }
    $userId = (int)$user['id'];
    $tableAccess = user_table_access($pdo, $userId);
    $action = $_GET['action'] ?? 'tables';

    if ($action === 'tables') {
        $stmt = $pdo->query('SHOW TABLES');
        $allTables = $stmt->fetchAll(PDO::FETCH_COLUMN);
        $tables = [];
        foreach ($allTables as $tableName) {
            $tableName = (string)$tableName;
            if (can_access_table($tableAccess, $tableName, 'rows')) {
                $tables[] = $tableName;
            }
        }
        json_response(200, ['ok' => true, 'tables' => $tables]);
    }

    if ($action === 'rows') {
        $table = trim((string)($_GET['table'] ?? ''));
        $limit = (int)($_GET['limit'] ?? 100);
        $limit = max(1, min($limit, 500));

        if ($table === '') {
            json_response(400, ['ok' => false, 'error' => 'Missing table parameter.']);
        }

        $stmt = $pdo->query('SHOW TABLES');
        $allowedTables = $stmt->fetchAll(PDO::FETCH_COLUMN);

        if (!in_array($table, $allowedTables, true)) {
            json_response(400, ['ok' => false, 'error' => 'Invalid table name.']);
        }
        if (!can_access_table($tableAccess, $table, 'rows')) {
            json_response(403, ['ok' => false, 'error' => 'No permission to view this table.']);
        }

        $pkStmt = $pdo->prepare("
            SELECT COLUMN_NAME
            FROM information_schema.columns
            WHERE table_schema = DATABASE()
              AND table_name = :table_name
              AND column_key = 'PRI'
            ORDER BY ordinal_position
            LIMIT 1
        ");
        $pkStmt->bindValue(':table_name', $table, PDO::PARAM_STR);
        $pkStmt->execute();
        $primaryKey = $pkStmt->fetchColumn() ?: null;

        $safeTable = str_replace('`', '``', $table);
        $query = "SELECT * FROM `{$safeTable}` LIMIT :row_limit";
        $stmt = $pdo->prepare($query);
        $stmt->bindValue(':row_limit', $limit, PDO::PARAM_INT);
        $stmt->execute();
        $rows = $stmt->fetchAll();

        json_response(200, [
            'ok' => true,
            'table' => $table,
            'primary_key' => $primaryKey,
            'count' => count($rows),
            'rows' => $rows,
        ]);
    }

    if ($action === 'pdf') {
        $table = trim((string)($_GET['table'] ?? ''));
        $pkCol = trim((string)($_GET['pk_col'] ?? ''));
        $pkVal = (string)($_GET['pk_val'] ?? '');
        $blobCol = trim((string)($_GET['blob_col'] ?? 'pdf_blob'));

        if ($table === '' || $pkCol === '' || $pkVal === '') {
            json_response(400, ['ok' => false, 'error' => 'Missing table, pk_col, or pk_val parameter.']);
        }

        $stmt = $pdo->query('SHOW TABLES');
        $allowedTables = $stmt->fetchAll(PDO::FETCH_COLUMN);
        if (!in_array($table, $allowedTables, true)) {
            json_response(400, ['ok' => false, 'error' => 'Invalid table name.']);
        }
        if (!can_access_table($tableAccess, $table, 'pdf')) {
            json_response(403, ['ok' => false, 'error' => 'No permission to view PDF for this table.']);
        }

        $colStmt = $pdo->prepare("SHOW COLUMNS FROM `" . str_replace('`', '``', $table) . "`");
        $colStmt->execute();
        $columns = $colStmt->fetchAll(PDO::FETCH_COLUMN, 0);
        if (!in_array($pkCol, $columns, true) || !in_array($blobCol, $columns, true)) {
            json_response(400, ['ok' => false, 'error' => 'Invalid column name.']);
        }

        $safeTable = str_replace('`', '``', $table);
        $safePkCol = str_replace('`', '``', $pkCol);
        $safeBlobCol = str_replace('`', '``', $blobCol);

        $query = "
            SELECT `{$safeBlobCol}` AS pdf_data
            FROM `{$safeTable}`
            WHERE `{$safePkCol}` = :pk_val
            LIMIT 1
        ";
        $pdfStmt = $pdo->prepare($query);
        $pdfStmt->bindValue(':pk_val', $pkVal, PDO::PARAM_STR);
        $pdfStmt->execute();
        $pdfData = $pdfStmt->fetchColumn();

        if ($pdfData === false || $pdfData === null) {
            json_response(404, ['ok' => false, 'error' => 'PDF not found for that row.']);
        }

        if (ob_get_length() > 0) {
            ob_clean();
        }
        header('Content-Type: application/pdf');
        header('Content-Disposition: inline; filename="document.pdf"');
        echo $pdfData;
        exit;
    }

    json_response(400, ['ok' => false, 'error' => 'Unknown action.']);
} catch (Throwable $e) {
    json_response(500, ['ok' => false, 'error' => $e->getMessage()]);
}
