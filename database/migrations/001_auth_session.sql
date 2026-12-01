
DROP PROCEDURE IF EXISTS `wp1_add_column_if_missing`;

DELIMITER $$
CREATE PROCEDURE `wp1_add_column_if_missing`(
    IN p_table VARCHAR(64),
    IN p_column VARCHAR(64),
    IN p_definition TEXT
)
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = p_table
          AND COLUMN_NAME = p_column
    ) THEN
        SET @wp1_ddl = CONCAT('ALTER TABLE `', p_table, '` ADD COLUMN ', p_definition);
        PREPARE wp1_stmt FROM @wp1_ddl;
        EXECUTE wp1_stmt;
        DEALLOCATE PREPARE wp1_stmt;
    END IF;
END$$
DELIMITER ;

CALL `wp1_add_column_if_missing`(
    'users',
    'session_version',
    '`session_version` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `status`'
);

CALL `wp1_add_column_if_missing`(
    'users',
    'password_changed_at',
    '`password_changed_at` DATETIME NULL DEFAULT NULL AFTER `session_version`'
);

CALL `wp1_add_column_if_missing`(
    'users',
    'last_login_at',
    '`last_login_at` DATETIME NULL DEFAULT NULL AFTER `password_changed_at`'
);

DROP PROCEDURE IF EXISTS `wp1_add_column_if_missing`;

-- 2. Bucket rate limiting (fixed window, satu baris per scope+identifier)
--    identifier disimpan sebagai HMAC-SHA256 (pseudonim), bukan email/IP.
CREATE TABLE IF NOT EXISTS `login_attempts` (
    `id`                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `scope`             VARCHAR(16) NOT NULL,
    `identifier_hash`   CHAR(64) NOT NULL,
    `attempt_count`     INT UNSIGNED NOT NULL DEFAULT 0,
    `window_started_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_login_attempts_scope_identifier` (`scope`, `identifier_hash`),
    KEY `idx_login_attempts_updated` (`updated_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

