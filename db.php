<?php
declare(strict_types=1);

/**
 * Returns a shared PDO connection.
 * Configure credentials in db_config.php.
 */
function db(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $config = require __DIR__ . '/db_config.php';

    if (!is_array($config)) {
        throw new RuntimeException('Invalid DB config: db_config.php must return an array.');
    }

    $host = (string)($config['host'] ?? '127.0.0.1');
    $port = (string)($config['port'] ?? '3306');
    $name = (string)($config['name'] ?? '');
    $user = (string)($config['user'] ?? '');
    $pass = (string)($config['pass'] ?? '');
    $charset = (string)($config['charset'] ?? 'utf8mb4');

    if ($name === '' || $user === '') {
        throw new RuntimeException('Missing DB config values: name or user.');
    }

    $dsn = "mysql:host={$host};port={$port};dbname={$name};charset={$charset}";

    $pdo = new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);

    return $pdo;
}
