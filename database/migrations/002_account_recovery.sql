-- =====================================================================
-- Section 2 Migration: Account Recovery & Token Hardening
-- File   : database/migrations/002_account_recovery.sql
-- Target : MySQL 8.0+ (Docker) / MariaDB 10.4+ (XAMPP)
--
-- Sifat  : additive & idempotent. Old reset tokens without a user_id are
--          intentionally invalidated: they were not bound to an account or
--          session version and must not remain usable after this upgrade.
--
-- Apply  : mysql -u <user> -p <database> < database/migrations/002_account_recovery.sql
-- Prasyarat: database/migrations/001_auth_session.sql sudah diterapkan.
-- =====================================================================

DROP PROCEDURE IF EXISTS `wp2_add_column_if_missing`;
DROP PROCEDURE IF EXISTS `wp2_add_index_if_missing`;
DROP PROCEDURE IF EXISTS `wp2_add_fk_if_missing`;

DELIMITER $$

CREATE PROCEDURE `wp2_add_column_if_missing`(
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
        SET @wp2_ddl = CONCAT('ALTER TABLE `', p_table, '` ADD COLUMN ', p_definition);
        PREPARE wp2_stmt FROM @wp2_ddl;
        EXECUTE wp2_stmt;
        DEALLOCATE PREPARE wp2_stmt;
    END IF;
END$$

CREATE PROCEDURE `wp2_add_index_if_missing`(
    IN p_table VARCHAR(64),
    IN p_index VARCHAR(64),
    IN p_definition TEXT
)
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.STATISTICS
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = p_table
          AND INDEX_NAME = p_index
    ) THEN
        SET @wp2_ddl = CONCAT('ALTER TABLE `', p_table, '` ADD ', p_definition);
        PREPARE wp2_stmt FROM @wp2_ddl;
        EXECUTE wp2_stmt;
        DEALLOCATE PREPARE wp2_stmt;
    END IF;
END$$

CREATE PROCEDURE `wp2_add_fk_if_missing`(
    IN p_table VARCHAR(64),
    IN p_column VARCHAR(64),
    IN p_ref_table VARCHAR(64),
    IN p_constraint VARCHAR(64),
    IN p_definition TEXT
)
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.KEY_COLUMN_USAGE
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = p_table
          AND COLUMN_NAME = p_column
          AND REFERENCED_TABLE_NAME = p_ref_table
    ) THEN
        SET @wp2_ddl = CONCAT('ALTER TABLE `', p_table, '` ADD CONSTRAINT `', p_constraint, '` ', p_definition);
        PREPARE wp2_stmt FROM @wp2_ddl;
        EXECUTE wp2_stmt;
        DEALLOCATE PREPARE wp2_stmt;
    END IF;
END$$

DELIMITER ;

-- ---------------------------------------------------------------------
-- 1. Create the hardened table on fresh installations
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `password_resets` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` INT NOT NULL,
    `email` VARCHAR(150) NOT NULL,
    `token_hash` CHAR(64) NOT NULL,
    `session_version` INT UNSIGNED NOT NULL DEFAULT 0,
    `expires_at` DATETIME NOT NULL,
    `used_at` DATETIME NULL DEFAULT NULL,
    `requested_ip_hash` CHAR(64) NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_password_resets_token_hash` (`token_hash`),
    KEY `idx_password_resets_user` (`user_id`),
    KEY `idx_password_resets_email` (`email`),
    KEY `idx_password_resets_expires` (`expires_at`),
    CONSTRAINT `fk_password_resets_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- 2. Upgrade an old table additively
-- ---------------------------------------------------------------------
CALL `wp2_add_column_if_missing`('password_resets', 'user_id', '`user_id` INT NULL AFTER `id`');
CALL `wp2_add_column_if_missing`('password_resets', 'session_version', '`session_version` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `token_hash`');
CALL `wp2_add_column_if_missing`('password_resets', 'used_at', '`used_at` DATETIME NULL DEFAULT NULL AFTER `expires_at`');
CALL `wp2_add_column_if_missing`('password_resets', 'requested_ip_hash', '`requested_ip_hash` CHAR(64) NULL DEFAULT NULL AFTER `used_at`');

-- ---------------------------------------------------------------------
-- 3. Invalidate legacy tokens and remove rows that cannot be bound
-- ---------------------------------------------------------------------
DELETE FROM `password_resets` WHERE `user_id` IS NULL;
DELETE `pr` FROM `password_resets` `pr`
LEFT JOIN `users` `u` ON `u`.`id` = `pr`.`user_id`
WHERE `u`.`id` IS NULL;

-- A token hash must be unique before the unique index is created.
DELETE `p1` FROM `password_resets` `p1`
INNER JOIN `password_resets` `p2`
    ON `p1`.`token_hash` = `p2`.`token_hash`
   AND `p1`.`id` > `p2`.`id`;

ALTER TABLE `password_resets`
    MODIFY COLUMN `user_id` INT NOT NULL,
    MODIFY COLUMN `email` VARCHAR(150) NOT NULL,
    MODIFY COLUMN `token_hash` CHAR(64) NOT NULL;

-- ---------------------------------------------------------------------
-- 4. Indexes and foreign key (idempotent)
-- ---------------------------------------------------------------------
CALL `wp2_add_index_if_missing`(
    'password_resets',
    'uq_password_resets_token_hash',
    'UNIQUE KEY `uq_password_resets_token_hash` (`token_hash`)'
);
CALL `wp2_add_index_if_missing`(
    'password_resets',
    'idx_password_resets_user',
    'KEY `idx_password_resets_user` (`user_id`)'
);
CALL `wp2_add_index_if_missing`(
    'password_resets',
    'idx_password_resets_expires',
    'KEY `idx_password_resets_expires` (`expires_at`)'
);
CALL `wp2_add_fk_if_missing`(
    'password_resets',
    'user_id',
    'users',
    'fk_password_resets_user',
    'FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE'
);

DROP PROCEDURE IF EXISTS `wp2_add_column_if_missing`;
DROP PROCEDURE IF EXISTS `wp2_add_index_if_missing`;
DROP PROCEDURE IF EXISTS `wp2_add_fk_if_missing`;

-- ---------------------------------------------------------------------
-- 5. Verification (run manually)
-- ---------------------------------------------------------------------
-- SHOW COLUMNS FROM password_resets;
-- SHOW INDEX FROM password_resets;
-- SELECT COUNT(*) FROM password_resets WHERE user_id IS NULL;            -- harus 0
-- SELECT COUNT(*) FROM password_resets WHERE used_at IS NULL
--   AND expires_at > NOW();                                               -- token aktif

-- ---------------------------------------------------------------------
-- Rollback (manual, only if truly necessary)
-- ---------------------------------------------------------------------
-- ALTER TABLE password_resets DROP FOREIGN KEY fk_password_resets_user;
-- ALTER TABLE password_resets DROP INDEX uq_password_resets_token_hash;
-- ALTER TABLE password_resets DROP COLUMN requested_ip_hash;
-- ALTER TABLE password_resets DROP COLUMN used_at;
-- ALTER TABLE password_resets DROP COLUMN session_version;
-- ALTER TABLE password_resets DROP COLUMN user_id;
