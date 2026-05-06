CREATE DATABASE IF NOT EXISTS secure_secret_sharing
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE secure_secret_sharing;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  email VARCHAR(190) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  public_key MEDIUMTEXT NOT NULL,
  encrypted_private_key MEDIUMTEXT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS secrets (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner_id INT UNSIGNED NOT NULL,
  original_name VARCHAR(255) NOT NULL,
  stored_name VARCHAR(255) NOT NULL UNIQUE,
  type ENUM('file','text') NOT NULL,
  mime_type VARCHAR(120) NOT NULL,
  size_bytes INT UNSIGNED NOT NULL,
  iv VARCHAR(64) NOT NULL,
  auth_tag VARCHAR(64) NOT NULL,
  sha256_hash CHAR(64) NOT NULL,
  expires_at DATETIME NULL,
  max_downloads INT UNSIGNED NULL,
  download_count INT UNSIGNED NOT NULL DEFAULT 0,
  is_revoked TINYINT(1) NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_secrets_owner (owner_id),
  CONSTRAINT fk_secrets_owner
    FOREIGN KEY (owner_id) REFERENCES users(id)
    ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS secret_recipients (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  secret_id INT UNSIGNED NOT NULL,
  recipient_id INT UNSIGNED NOT NULL,
  encrypted_aes_key TEXT NOT NULL,
  has_opened TINYINT(1) NOT NULL DEFAULT 0,
  opened_at DATETIME NULL,
  UNIQUE KEY uniq_secret_recipient (secret_id, recipient_id),
  INDEX idx_secret_recipients_recipient (recipient_id),
  CONSTRAINT fk_secret_recipients_secret
    FOREIGN KEY (secret_id) REFERENCES secrets(id)
    ON DELETE CASCADE,
  CONSTRAINT fk_secret_recipients_user
    FOREIGN KEY (recipient_id) REFERENCES users(id)
    ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT UNSIGNED NULL,
  action VARCHAR(80) NOT NULL,
  ip_address VARCHAR(45) NOT NULL,
  user_agent VARCHAR(255) NOT NULL,
  details TEXT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_audit_user (user_id),
  INDEX idx_audit_action (action),
  CONSTRAINT fk_audit_user
    FOREIGN KEY (user_id) REFERENCES users(id)
    ON DELETE SET NULL
) ENGINE=InnoDB;

