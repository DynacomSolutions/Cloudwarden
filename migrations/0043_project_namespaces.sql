CREATE TABLE `sm_namespace_audit_logs` (
	`uuid` text PRIMARY KEY NOT NULL,
	`organization_uuid` text NOT NULL,
	`namespace_uuid` text NOT NULL,
	`namespace` text NOT NULL,
	`repository` text NOT NULL,
	`action` text NOT NULL,
	`operation` text NOT NULL,
	`actor_id` text NOT NULL,
	`principal` text NOT NULL,
	`thread_id` text NOT NULL,
	`parent_thread_id` text,
	`delegation_depth` integer DEFAULT 0 NOT NULL,
	`grant_generation` integer NOT NULL,
	`bootstrap_approval_id` text,
	`shared_ref` text,
	`target_app_id` text,
	`outcome` text NOT NULL,
	`reason` text,
	`lease_id` text,
	`lease_expires_at` integer,
	`timestamp` integer NOT NULL,
	FOREIGN KEY (`organization_uuid`) REFERENCES `organizations`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`namespace_uuid`) REFERENCES `sm_project_namespaces`(`uuid`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `sm_namespace_audit_org_ts_idx` ON `sm_namespace_audit_logs` (`organization_uuid`,`timestamp`);--> statement-breakpoint
CREATE INDEX `sm_namespace_audit_ns_ts_idx` ON `sm_namespace_audit_logs` (`namespace_uuid`,`timestamp`);--> statement-breakpoint
CREATE TABLE `sm_namespace_leases` (
	`uuid` text PRIMARY KEY NOT NULL,
	`organization_uuid` text NOT NULL,
	`namespace_uuid` text NOT NULL,
	`shared_ref_namespace_uuid` text,
	`shared_ref` text,
	`target_app_id` text,
	`operation` text NOT NULL,
	`access_mode` text NOT NULL,
	`actor_user_uuid` text,
	`actor_service_account_uuid` text,
	`principal` text NOT NULL,
	`thread_id` text NOT NULL,
	`parent_thread_id` text,
	`delegation_depth` integer DEFAULT 0 NOT NULL,
	`grant_generation` integer NOT NULL,
	`org_grant_generation` integer,
	`issued_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`revoked_at` integer,
	FOREIGN KEY (`organization_uuid`) REFERENCES `organizations`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`namespace_uuid`) REFERENCES `sm_project_namespaces`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`shared_ref_namespace_uuid`) REFERENCES `sm_project_namespaces`(`uuid`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `sm_namespace_leases_ns_idx` ON `sm_namespace_leases` (`namespace_uuid`);--> statement-breakpoint
CREATE INDEX `sm_namespace_leases_shared_ns_idx` ON `sm_namespace_leases` (`shared_ref_namespace_uuid`);--> statement-breakpoint
CREATE INDEX `sm_namespace_leases_org_exp_idx` ON `sm_namespace_leases` (`organization_uuid`,`expires_at`);--> statement-breakpoint
CREATE TABLE `sm_namespace_shared_refs` (
	`namespace_uuid` text NOT NULL,
	`shared_ref` text NOT NULL,
	`access_mode` text DEFAULT 'read_only' NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`namespace_uuid`, `shared_ref`),
	FOREIGN KEY (`namespace_uuid`) REFERENCES `sm_project_namespaces`(`uuid`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `sm_namespace_shared_refs_ref_idx` ON `sm_namespace_shared_refs` (`shared_ref`);--> statement-breakpoint
CREATE TABLE `sm_project_namespaces` (
	`uuid` text PRIMARY KEY NOT NULL,
	`organization_uuid` text NOT NULL,
	`project_uuid` text,
	`namespace` text NOT NULL,
	`kind` text DEFAULT 'app' NOT NULL,
	`repository` text NOT NULL,
	`access_policy` text NOT NULL,
	`orchestrator_project` text NOT NULL,
	`inherit_to_delegated_workers` integer DEFAULT true NOT NULL,
	`max_delegation_depth` integer DEFAULT 2 NOT NULL,
	`grant_generation` integer DEFAULT 1 NOT NULL,
	`bootstrap_approval_id` text NOT NULL,
	`status` text DEFAULT 'active' NOT NULL,
	`custody_mode` text DEFAULT 'short_lived_lease' NOT NULL,
	`revoked_at` integer,
	`revoked_by_user_uuid` text,
	`revocation_reason` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_uuid`) REFERENCES `organizations`(`uuid`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`project_uuid`) REFERENCES `sm_projects`(`uuid`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `sm_project_namespaces_org_ns_unique` ON `sm_project_namespaces` (`organization_uuid`,`namespace`);--> statement-breakpoint
CREATE INDEX `sm_project_namespaces_org_idx` ON `sm_project_namespaces` (`organization_uuid`);--> statement-breakpoint
CREATE UNIQUE INDEX `sm_project_namespaces_project_unique` ON `sm_project_namespaces` (`project_uuid`);--> statement-breakpoint
ALTER TABLE `sm_secrets` ADD `proxy_only` integer DEFAULT false NOT NULL;