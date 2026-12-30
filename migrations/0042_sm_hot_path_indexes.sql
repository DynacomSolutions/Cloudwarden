DROP INDEX `sm_access_policies_sa_idx`;--> statement-breakpoint
CREATE INDEX `sm_access_policies_sa_grants_idx` ON `sm_access_policies` (`service_account_uuid`,`organization_uuid`,`granted_project_uuid`,`granted_secret_uuid`,`granted_service_account_uuid`,`read`,`write`);--> statement-breakpoint
DROP INDEX `sm_secrets_organization_idx`;--> statement-breakpoint
CREATE INDEX `sm_secrets_org_deleted_idx` ON `sm_secrets` (`organization_uuid`,`deleted_at`);