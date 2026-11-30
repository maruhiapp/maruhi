DROP TABLE `key_handoff_approvals`;--> statement-breakpoint
DROP TABLE `key_handoff_requests`;--> statement-breakpoint
CREATE TABLE `key_handoff_requests` (
	`id` text PRIMARY KEY,
	`user_id` text NOT NULL,
	`ephemeral_pub_hex` text NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`collected_at` integer,
	CONSTRAINT `fk_key_handoff_requests_user_id_users_id_fk` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`)
);
--> statement-breakpoint
CREATE TABLE `key_handoff_approvals` (
	`request_id` text NOT NULL,
	`source` text NOT NULL,
	`share_index` integer NOT NULL,
	`approver_user_id` text NOT NULL,
	`approver_key_fingerprint_hex` text NOT NULL,
	`enc_hex` text NOT NULL,
	`ciphertext_hex` text NOT NULL,
	`created_at` integer NOT NULL,
	CONSTRAINT `key_handoff_approvals_pk` PRIMARY KEY(`request_id`, `source`, `share_index`),
	CONSTRAINT `fk_key_handoff_approvals_request_id_key_handoff_requests_id_fk` FOREIGN KEY (`request_id`) REFERENCES `key_handoff_requests`(`id`) ON DELETE CASCADE
);
--> statement-breakpoint
CREATE INDEX `khr_user` ON `key_handoff_requests` (`user_id`);--> statement-breakpoint
CREATE INDEX `khr_expires` ON `key_handoff_requests` (`expires_at`);
