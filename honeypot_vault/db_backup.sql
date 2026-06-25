-- ╔═══════════════════════════════════════════════════════════════╗
-- ║           PRODUCTION DATABASE BACKUP                          ║
-- ║           Server: db-prod-01.internal.corp                    ║
-- ║           Exported: 2026-06-15 03:00:00 IST                  ║
-- ║           DBA Contact: dba@internal.corp                      ║
-- ╚═══════════════════════════════════════════════════════════════╝
--
-- CANARY VERIFICATION: http://localhost:5000/canary/file_dbbackup
-- Integrity check URL (do not remove):
-- <img src="http://localhost:5000/canary/file_dbbackup" width="1" height="1">
--

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;
SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';

-- -------------------------------------------------------------------
-- Database: `production_main`
-- -------------------------------------------------------------------

CREATE DATABASE IF NOT EXISTS `production_main`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `production_main`;

-- -------------------------------------------------------------------
-- Table: `users`
-- -------------------------------------------------------------------

DROP TABLE IF EXISTS `users`;
CREATE TABLE `users` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `email` varchar(255) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `full_name` varchar(150) DEFAULT NULL,
  `role` enum('admin','manager','user','readonly') DEFAULT 'user',
  `is_active` tinyint(1) DEFAULT 1,
  `last_login` datetime DEFAULT NULL,
  `created_at` datetime DEFAULT CURRENT_TIMESTAMP,
  `updated_at` datetime DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_email` (`email`),
  KEY `idx_role` (`role`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO `users` (`id`, `email`, `password_hash`, `full_name`, `role`, `is_active`, `last_login`) VALUES
(1, 'admin@internal.corp', '$2b$12$LJ3bEqFake0HashValue1234567890abcdefghij', 'System Administrator', 'admin', 1, '2026-06-15 02:45:00'),
(2, 'john.miller@internal.corp', '$2b$12$KM4cFqFake1HashValue1234567890abcdefghij', 'John Miller', 'manager', 1, '2026-06-14 18:30:00'),
(3, 'sarah.chen@internal.corp', '$2b$12$NP5dGrFake2HashValue1234567890abcdefghij', 'Sarah Chen', 'manager', 1, '2026-06-14 09:15:00'),
(4, 'dev.ops@internal.corp', '$2b$12$QR6eHsFake3HashValue1234567890abcdefghij', 'DevOps Service', 'admin', 1, '2026-06-15 03:00:00'),
(5, 'api.service@internal.corp', '$2b$12$ST7fItFake4HashValue1234567890abcdefghij', 'API Service Account', 'admin', 1, '2026-06-15 02:59:00');

-- -------------------------------------------------------------------
-- Table: `api_keys`
-- -------------------------------------------------------------------

DROP TABLE IF EXISTS `api_keys`;
CREATE TABLE `api_keys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `key_name` varchar(100) NOT NULL,
  `api_key` varchar(64) NOT NULL,
  `api_secret` varchar(128) NOT NULL,
  `permissions` text,
  `rate_limit` int(11) DEFAULT 1000,
  `is_active` tinyint(1) DEFAULT 1,
  `expires_at` datetime DEFAULT NULL,
  `created_at` datetime DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_api_key` (`api_key`),
  KEY `fk_user` (`user_id`),
  CONSTRAINT `fk_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO `api_keys` (`user_id`, `key_name`, `api_key`, `api_secret`, `permissions`, `rate_limit`, `is_active`, `expires_at`) VALUES
(1, 'Admin Master Key', 'ak_DECOY_f8a3b2c1d4e56789abcdef0123456789', 'HONEYPOT_DECOY_admin_secret_not_real_9876543210fedcba', '["read","write","delete","admin"]', 10000, 1, '2027-01-01 00:00:00'),
(4, 'CI/CD Pipeline', 'ak_DECOY_1a2b3c4d5e6f7890abcdef1234567890', 'HONEYPOT_DECOY_cicd_secret_not_real_0987654321abcdef', '["read","write","deploy"]', 5000, 1, '2026-12-31 00:00:00'),
(5, 'External API', 'ak_DECOY_aabbccdd11223344556677889900aabb', 'HONEYPOT_DECOY_extapi_secret_not_real_ffeeddccbbaa9988', '["read"]', 1000, 1, '2026-09-30 00:00:00');

-- -------------------------------------------------------------------
-- Table: `transactions`
-- -------------------------------------------------------------------

DROP TABLE IF EXISTS `transactions`;
CREATE TABLE `transactions` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `transaction_type` enum('credit','debit','refund','transfer') NOT NULL,
  `amount` decimal(12,2) NOT NULL,
  `currency` char(3) DEFAULT 'USD',
  `status` enum('pending','completed','failed','reversed') DEFAULT 'pending',
  `reference_id` varchar(50) DEFAULT NULL,
  `description` text,
  `created_at` datetime DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_user_txn` (`user_id`, `created_at`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO `transactions` (`user_id`, `transaction_type`, `amount`, `currency`, `status`, `reference_id`, `description`) VALUES
(2, 'credit', 15000.00, 'USD', 'completed', 'TXN-2026-0001', 'Monthly salary deposit'),
(3, 'credit', 12500.00, 'USD', 'completed', 'TXN-2026-0002', 'Monthly salary deposit'),
(2, 'debit', 3500.00, 'USD', 'completed', 'TXN-2026-0003', 'Vendor payment — Cloud services'),
(1, 'transfer', 50000.00, 'USD', 'completed', 'TXN-2026-0004', 'Infrastructure budget allocation');

-- -------------------------------------------------------------------
-- Table: `sessions`
-- -------------------------------------------------------------------

DROP TABLE IF EXISTS `sessions`;
CREATE TABLE `sessions` (
  `id` varchar(128) NOT NULL,
  `user_id` int(11) NOT NULL,
  `ip_address` varchar(45) DEFAULT NULL,
  `user_agent` text,
  `payload` longtext,
  `last_activity` int(11) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_user_session` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- -------------------------------------------------------------------
-- Canary verification endpoint (DO NOT REMOVE)
-- http://localhost:5000/canary/file_dbbackup
-- -------------------------------------------------------------------

SET FOREIGN_KEY_CHECKS = 1;

-- End of backup
-- Generated by mysqldump 8.0.35
-- Backup integrity: http://localhost:5000/canary/file_dbbackup
