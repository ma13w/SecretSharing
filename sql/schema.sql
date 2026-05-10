CREATE DATABASE IF NOT EXISTS secure_secret_sharing
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE secure_secret_sharing;

CREATE TABLE IF NOT EXISTS session_codes (
  session_code CHAR(16) PRIMARY KEY,
  crypto_secret_enc TEXT NOT NULL,
  crypto_secret_iv VARCHAR(64) NOT NULL,
  crypto_secret_tag VARCHAR(64) NOT NULL,
  kek_version TINYINT UNSIGNED NOT NULL DEFAULT 1,
  last_seen_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_session_codes_last_seen_at (last_seen_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS secrets (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner_session_code CHAR(16) NOT NULL,
  original_name VARCHAR(255) NOT NULL,
  stored_name VARCHAR(255) NOT NULL UNIQUE,
  type ENUM('text') NOT NULL,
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
  INDEX idx_secrets_owner_code (owner_session_code)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS secret_recipients (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  secret_id INT UNSIGNED NOT NULL,
  recipient_code CHAR(16) NOT NULL,
  encrypted_aes_key TEXT NOT NULL,
  has_opened TINYINT(1) NOT NULL DEFAULT 0,
  opened_at DATETIME NULL,
  UNIQUE KEY uniq_secret_recipient_code (secret_id, recipient_code),
  INDEX idx_secret_recipients_code (recipient_code),
  CONSTRAINT fk_secret_recipients_secret
    FOREIGN KEY (secret_id) REFERENCES secrets(id)
    ON DELETE CASCADE
) ENGINE=InnoDB;
