CREATE INDEX `sm_access_policies_org_grantee_idx` ON `sm_access_policies` (`organization_uuid`,`organization_user_uuid`,`group_uuid`,`service_account_uuid`);--> statement-breakpoint
CREATE INDEX `sm_secrets_org_deleted_idx` ON `sm_secrets` (`organization_uuid`,`deleted_at`);--> statement-breakpoint
CREATE INDEX `sm_secrets_projects_secret_idx` ON `sm_secrets_projects` (`secret_uuid`,`project_uuid`);--> statement-breakpoint
CREATE INDEX `sm_access_tokens_sa_expires_idx` ON `sm_access_tokens` (`service_account_uuid`,`expires_at`);
