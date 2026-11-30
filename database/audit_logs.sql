CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    actor_user_id INT NULL,
    actor_role VARCHAR(16) NULL,
    action VARCHAR(80) NOT NULL,
    target_type VARCHAR(32) NULL,
    target_id INT NULL,
    status ENUM('success', 'denied', 'failed', 'blocked') NOT NULL,
    details TEXT NOT NULL,
    request_method VARCHAR(16) NULL,
    request_path VARCHAR(255) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audit_actor (actor_user_id, action, status, created_at),
    INDEX idx_audit_status (status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
