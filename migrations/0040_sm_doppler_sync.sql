CREATE TABLE `sm_doppler_sync_configs` (
	`uuid` text PRIMARY KEY NOT NULL,
	`organization_uuid` text NOT NULL,
	`project_uuid` text NOT NULL,
	`name` text NOT NULL,
	`doppler_project` text NOT NULL,
	`doppler_config` text NOT NULL,
	`sealed_secrets` text NOT NULL,
	`key_allowlist` text,
	`key_prefix` text,
	`include_doppler_meta` integer DEFAULT false NOT NULL,
	`enabled` integer DEFAULT true NOT NULL,
	`schedule_cron` text,
	`next_sync_at` integer,
	`lease_until` integer DEFAULT 0 NOT NULL,
	`lease_owner` text,
	`last_sync_at` integer,
	`last_sync_status` text DEFAULT 'never' NOT NULL,
	`last_sync_error` text,
	`last_conflict_count` integer DEFAULT 0 NOT NULL,
	`failure_count` integer DEFAULT 0 NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_uuid`) REFERENCES `organizations`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`project_uuid`) REFERENCES `sm_projects`(`uuid`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `sm_doppler_sync_configs_org_idx` ON `sm_doppler_sync_configs` (`organization_uuid`);--> statement-breakpoint
CREATE INDEX `sm_doppler_sync_configs_project_idx` ON `sm_doppler_sync_configs` (`project_uuid`);--> statement-breakpoint
CREATE INDEX `sm_doppler_sync_configs_due_idx` ON `sm_doppler_sync_configs` (`enabled`,`next_sync_at`);--> statement-breakpoint
CREATE UNIQUE INDEX `sm_doppler_sync_configs_pair_unique` ON `sm_doppler_sync_configs` (`organization_uuid`,`project_uuid`,`doppler_project`,`doppler_config`);--> statement-breakpoint
CREATE TABLE `sm_doppler_sync_items` (
	`uuid` text PRIMARY KEY NOT NULL,
	`sync_config_uuid` text NOT NULL,
	`organization_uuid` text NOT NULL,
	`secret_uuid` text,
	`doppler_key` text NOT NULL,
	`last_doppler_value_hash` text NOT NULL,
	`last_synced_ciphertext_hash` text NOT NULL,
	`last_synced_revision_at` integer NOT NULL,
	`status` text DEFAULT 'synced' NOT NULL,
	`conflict_reason` text,
	`conflict_detected_at` integer,
	`pending_doppler_value_hash` text,
	`last_synced_at` integer NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`sync_config_uuid`) REFERENCES `sm_doppler_sync_configs`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`organization_uuid`) REFERENCES `organizations`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`secret_uuid`) REFERENCES `sm_secrets`(`uuid`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `sm_doppler_sync_items_config_key_unique` ON `sm_doppler_sync_items` (`sync_config_uuid`,`doppler_key`);--> statement-breakpoint
CREATE INDEX `sm_doppler_sync_items_secret_idx` ON `sm_doppler_sync_items` (`secret_uuid`);--> statement-breakpoint
CREATE TABLE `sm_doppler_sync_runs` (
	`uuid` text PRIMARY KEY NOT NULL,
	`sync_config_uuid` text NOT NULL,
	`organization_uuid` text NOT NULL,
	`trigger` text NOT NULL,
	`triggered_by_user_uuid` text,
	`status` text NOT NULL,
	`created_count` integer DEFAULT 0 NOT NULL,
	`updated_count` integer DEFAULT 0 NOT NULL,
	`unchanged_count` integer DEFAULT 0 NOT NULL,
	`overwritten_count` integer DEFAULT 0 NOT NULL,
	`conflict_count` integer DEFAULT 0 NOT NULL,
	`removed_upstream_count` integer DEFAULT 0 NOT NULL,
	`conflicts_json` text DEFAULT '[]' NOT NULL,
	`removed_upstream_json` text DEFAULT '[]' NOT NULL,
	`error` text,
	`started_at` integer NOT NULL,
	`finished_at` integer NOT NULL,
	FOREIGN KEY (`sync_config_uuid`) REFERENCES `sm_doppler_sync_configs`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`organization_uuid`) REFERENCES `organizations`(`uuid`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `sm_doppler_sync_runs_config_idx` ON `sm_doppler_sync_runs` (`sync_config_uuid`,`started_at`);