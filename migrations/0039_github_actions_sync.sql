CREATE TABLE `gh_actions_sync_runs` (
	`uuid` text PRIMARY KEY NOT NULL,
	`organization_uuid` text NOT NULL,
	`target_uuid` text NOT NULL,
	`trigger` text NOT NULL,
	`actor_uuid` text,
	`status` text NOT NULL,
	`secrets_synced` integer DEFAULT 0 NOT NULL,
	`variables_synced` integer DEFAULT 0 NOT NULL,
	`failed_count` integer DEFAULT 0 NOT NULL,
	`items` text,
	`destination` text,
	`changed_fields` text,
	`error` text,
	`started_at` integer NOT NULL,
	`finished_at` integer
);
--> statement-breakpoint
CREATE INDEX `gh_actions_sync_runs_org_idx` ON `gh_actions_sync_runs` (`organization_uuid`,`started_at`);--> statement-breakpoint
CREATE INDEX `gh_actions_sync_runs_target_idx` ON `gh_actions_sync_runs` (`target_uuid`,`started_at`);--> statement-breakpoint
CREATE INDEX `gh_actions_sync_runs_started_idx` ON `gh_actions_sync_runs` (`started_at`);--> statement-breakpoint
CREATE TABLE `gh_actions_sync_targets` (
	`uuid` text PRIMARY KEY NOT NULL,
	`organization_uuid` text NOT NULL,
	`name` text NOT NULL,
	`enabled` integer DEFAULT true NOT NULL,
	`scope` text NOT NULL,
	`owner` text NOT NULL,
	`repo` text,
	`api_base_url` text DEFAULT 'https://api.github.com' NOT NULL,
	`default_visibility` text,
	`default_selected_repository_ids` text,
	`mappings` text NOT NULL,
	`sealed_credentials` text NOT NULL,
	`schedule_cron` text,
	`sync_on_change` integer DEFAULT false NOT NULL,
	`next_run_at` integer,
	`lease_until` integer DEFAULT 0 NOT NULL,
	`lease_token` text,
	`config_revision` integer DEFAULT 1 NOT NULL,
	`last_synced_revision` integer,
	`last_run_at` integer,
	`last_success_at` integer,
	`last_status` text,
	`last_error` text,
	`failure_count` integer DEFAULT 0 NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_uuid`) REFERENCES `organizations`(`uuid`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `gh_actions_sync_targets_org_idx` ON `gh_actions_sync_targets` (`organization_uuid`);--> statement-breakpoint
CREATE INDEX `gh_actions_sync_targets_due_idx` ON `gh_actions_sync_targets` (`enabled`,`next_run_at`);