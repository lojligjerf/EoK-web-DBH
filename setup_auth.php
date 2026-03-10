<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    echo "This script can only be run from CLI.\n";
    exit(1);
}

require_once __DIR__ . '/db.php';

try {
    $pdo = db();
    $sql = file_get_contents(__DIR__ . '/auth_schema.sql');
    if ($sql === false) {
        throw new RuntimeException('Failed to read auth_schema.sql.');
    }

    $statements = preg_split('/;\s*(?:\r?\n|$)/', $sql);
    if (!is_array($statements)) {
        throw new RuntimeException('Failed to parse SQL statements.');
    }

    foreach ($statements as $statement) {
        $statement = trim($statement);
        if ($statement === '' || str_starts_with($statement, '--')) {
            continue;
        }
        $pdo->exec($statement);
    }

    echo "Auth schema setup completed.\n";
    echo "Next: create a login user with: php create_user.php <username> <password> [role]\n";
} catch (Throwable $e) {
    fwrite(STDERR, "Error: " . $e->getMessage() . PHP_EOL);
    exit(1);
}
