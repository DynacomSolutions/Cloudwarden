// Cloudwarden: dialog to create or edit an Entity or Owner Profile field.
import { ChangeDetectionStrategy, Component, inject, signal } from "@angular/core";
import { FormBuilder, Validators } from "@angular/forms";
import { firstValueFrom } from "rxjs";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { DIALOG_DATA, DialogRef, DialogService, ToastService } from "@bitwarden/components";

import { SharedModule } from "../../shared";

import { SmProject } from "./sm-api.service";
import { toastError, toastSuccess } from "./sm-dialogs";
import {
  ProfileMoveRollbackError,
  ProfileProjectAccessConfirmError,
  ProjectAccessGrantSummary,
  SmProfileService,
} from "./sm-profile.service";
import {
  ProfileTier,
  TIER1_PROJECT_NAME,
  TIER2_PROJECT_NAME,
  TIER3_DEFAULT_PROJECT_NAME,
  buildProfileSecretKey,
  isDowngradeTierMove,
  isReservedTierProjectName,
  normalizeProfileSegment,
  shouldMaskTierByDefault,
  tierBadgeI18nKey,
} from "./sm-profiles";

/** Opens a confirmation dialog warning before moving a field to a less restricted tier. */
export function confirmTierDowngrade(
  dialogs: DialogService,
  i18n: I18nService,
  fromTier: ProfileTier,
  toTier: ProfileTier,
): Promise<boolean> {
  const contentKey =
    toTier === "tier1" ? "cwProfileDowngradeToTier1Desc" : "cwProfileDowngradeTierDesc";
  return dialogs.openSimpleDialog({
    title: i18n.t("cwProfileDowngradeTitle"),
    content: i18n.t(
      contentKey,
      i18n.t(tierBadgeI18nKey(fromTier)),
      i18n.t(tierBadgeI18nKey(toTier)),
    ),
    type: "warning",
    acceptButtonText: { key: "cwProfileDowngradeConfirm" },
  });
}

/** Opens a confirmation dialog warning before saving to a Tier 2 or custom Tier 3 project with existing grants. */
export function confirmProjectAccessGrants(
  dialogs: DialogService,
  i18n: I18nService,
  summary: ProjectAccessGrantSummary,
): Promise<boolean> {
  const grantSummary = [
    i18n.t("cwProfileGrantUsers", String(summary.users)),
    i18n.t("cwProfileGrantGroups", String(summary.groups)),
    i18n.t("cwProfileGrantMachineAccounts", String(summary.machines)),
  ].join(", ");
  return dialogs.openSimpleDialog({
    title: i18n.t("cwProfileConfirmProjectAccessTitle"),
    content: i18n.t("cwProfileConfirmProjectAccessDesc", summary.projectName, grantSummary),
    type: "warning",
    acceptButtonText: { key: "cwProfileConfirmProjectAccessButton" },
  });
}

export interface ProfileFieldDialogData {
  organizationId: string;
  projects: SmProject[];
  entitySlug: string;
  fieldKey?: string;
  fieldLabel?: string;
  placeholder?: string;
  value?: string;
  note?: string;
  tier: ProfileTier;
  tier3ProjectName?: string;
  secretId?: string;
  multiline?: boolean;
  lockEntityAndField?: boolean;
}

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SharedModule],
  template: `
    <form [formGroup]="form" (ngSubmit)="save()">
      <bit-dialog [title]="dialogTitle">
        <div bitDialogContent class="tw-min-w-0">
          <div class="tw-grid tw-grid-cols-1 tw-gap-3 sm:tw-grid-cols-2">
            <bit-form-field class="tw-min-w-0">
              <bit-label>{{ "cwProfileEntitySlug" | i18n }}</bit-label>
              <input
                bitInput
                type="text"
                formControlName="entitySlug"
                [placeholder]="'cwProfileEntitySlugPlaceholder' | i18n"
                data-testid="cw-profile-entity-slug"
              />
            </bit-form-field>
            <bit-form-field class="tw-min-w-0">
              <bit-label>{{ "cwProfileFieldKey" | i18n }}</bit-label>
              <input
                bitInput
                type="text"
                formControlName="fieldKey"
                [placeholder]="'cwProfileFieldKeyPlaceholder' | i18n"
                data-testid="cw-profile-field-key"
              />
            </bit-form-field>
          </div>

          @if (previewKey()) {
            <p class="tw-mb-3 tw-break-all tw-font-mono tw-text-xs tw-text-muted">
              {{ "cwProfileKeyPreview" | i18n: previewKey() }}
            </p>
          }

          <bit-form-field class="tw-min-w-0">
            <bit-label>{{ "cwProfileTierLabel" | i18n }}</bit-label>
            <bit-select formControlName="tier" data-testid="cw-profile-field-tier">
              <bit-option
                value="tier1"
                [label]="('cwProfileTier1Option' | i18n) + ' (' + tier1Project + ')'"
              ></bit-option>
              <bit-option
                value="tier2"
                [label]="('cwProfileTier2Option' | i18n) + ' (' + tier2Project + ')'"
              ></bit-option>
              <bit-option
                value="tier3"
                [label]="('cwProfileTier3Option' | i18n) + ' (' + defaultTier3Project + ')'"
              ></bit-option>
            </bit-select>
          </bit-form-field>

          @if (form.value.tier === "tier3") {
            <bit-form-field class="tw-min-w-0">
              <bit-label>{{ "cwProfileTier3ProjectLabel" | i18n }}</bit-label>
              <input
                bitInput
                type="text"
                formControlName="tier3ProjectName"
                [placeholder]="defaultTier3Project"
                data-testid="cw-profile-tier3-project"
              />
            </bit-form-field>
          }

          <bit-form-field class="tw-min-w-0">
            <bit-label>{{ data.fieldLabel ?? ("value" | i18n) }}</bit-label>
            @if (isMultiline && revealed()) {
              <textarea
                bitInput
                rows="3"
                formControlName="value"
                [placeholder]="data.placeholder ?? ''"
                data-testid="cw-profile-field-value"
              ></textarea>
            } @else if (isMultiline) {
              <textarea
                bitInput
                rows="3"
                [value]="maskedMultilinePlaceholder()"
                readonly
                aria-readonly="true"
                [attr.aria-label]="data.fieldLabel ?? ('value' | i18n)"
                data-testid="cw-profile-field-value"
              ></textarea>
            } @else if (revealed()) {
              <input
                bitInput
                type="text"
                formControlName="value"
                [placeholder]="data.placeholder ?? ''"
                data-testid="cw-profile-field-value"
              />
            } @else {
              <input
                bitInput
                type="password"
                formControlName="value"
                [placeholder]="data.placeholder ?? ''"
                data-testid="cw-profile-field-value"
              />
            }
            <button
              type="button"
              bitSuffix
              [bitIconButton]="revealed() ? 'bwi-eye-slash' : 'bwi-eye'"
              [label]="'toggleVisibility' | i18n"
              (click)="revealed.set(!revealed())"
              data-testid="cw-profile-dialog-reveal"
            ></button>
          </bit-form-field>

          <bit-form-field class="tw-min-w-0">
            <bit-label>{{ "notes" | i18n }}</bit-label>
            <textarea
              bitInput
              rows="2"
              formControlName="note"
              [placeholder]="'cwProfileNotePlaceholder' | i18n"
            ></textarea>
          </bit-form-field>
        </div>
        <ng-container bitDialogFooter>
          <button
            type="submit"
            bitButton
            buttonType="primary"
            [disabled]="form.invalid || saving()"
            data-testid="cw-profile-dialog-save"
          >
            {{ "save" | i18n }}
          </button>
          <button type="button" bitButton buttonType="secondary" (click)="ref.close(false)">
            {{ "cancel" | i18n }}
          </button>
        </ng-container>
      </bit-dialog>
    </form>
  `,
})
export class SmProfileFieldDialogComponent {
  protected readonly data = inject<ProfileFieldDialogData>(DIALOG_DATA);
  protected readonly ref = inject<DialogRef<boolean>>(DialogRef);
  private readonly profileService = inject(SmProfileService);
  private readonly dialogs = inject(DialogService);
  private readonly toast = inject(ToastService);
  private readonly i18n = inject(I18nService);

  protected readonly tier1Project = TIER1_PROJECT_NAME;
  protected readonly tier2Project = TIER2_PROJECT_NAME;
  protected readonly defaultTier3Project = TIER3_DEFAULT_PROJECT_NAME;
  protected readonly isMultiline =
    Boolean(this.data.multiline) || (this.data.value ?? "").includes("\n");

  protected readonly saving = signal(false);
  protected readonly revealed = signal(
    this.data.secretId ? !shouldMaskTierByDefault(this.data.tier) : true,
  );
  protected readonly dialogTitle = this.data.secretId
    ? this.i18n.t("cwProfileEditField")
    : this.i18n.t("cwProfileAddField");

  protected readonly form = inject(FormBuilder).group({
    entitySlug: [
      { value: this.data.entitySlug, disabled: !!this.data.lockEntityAndField },
      [Validators.required, Validators.maxLength(100)],
    ],
    fieldKey: [
      { value: this.data.fieldKey ?? "", disabled: !!this.data.lockEntityAndField },
      [Validators.required, Validators.maxLength(200)],
    ],
    tier: [this.data.tier, [Validators.required]],
    tier3ProjectName: [
      this.data.tier3ProjectName ?? TIER3_DEFAULT_PROJECT_NAME,
      [Validators.maxLength(200)],
    ],
    value: [this.data.value ?? "", [Validators.required, Validators.maxLength(25000)]],
    note: [this.data.note ?? "", [Validators.maxLength(7000)]],
  });

  protected previewKey(): string {
    const raw = this.form.getRawValue();
    const entity = normalizeProfileSegment(raw.entitySlug ?? "");
    const field = normalizeProfileSegment(raw.fieldKey ?? "");
    if (!entity || !field) {
      return "";
    }
    return buildProfileSecretKey(entity, field);
  }

  protected maskedMultilinePlaceholder(): string {
    const lineCount = (this.form.value.value ?? "").split("\n").length;
    return Array.from({ length: Math.max(1, lineCount) }, () => "••••••••••••").join("\n");
  }

  protected async save() {
    if (this.form.invalid || this.saving()) {
      return;
    }
    const raw = this.form.getRawValue();
    const entitySlug = normalizeProfileSegment(raw.entitySlug ?? "");
    const fieldKey = normalizeProfileSegment(raw.fieldKey ?? "");
    if (!entitySlug || !fieldKey) {
      toastError(this.toast, new Error(this.i18n.t("cwProfileInvalidKey")));
      return;
    }
    const targetTier = (raw.tier ?? "tier2") as ProfileTier;
    const tier3ProjectName = (raw.tier3ProjectName ?? TIER3_DEFAULT_PROJECT_NAME).trim();
    if (targetTier === "tier3" && isReservedTierProjectName(tier3ProjectName)) {
      toastError(this.toast, new Error(this.i18n.t("cwProfileReservedProjectName")));
      return;
    }
    if (this.data.secretId && isDowngradeTierMove(this.data.tier, targetTier)) {
      const confirmed = await confirmTierDowngrade(
        this.dialogs,
        this.i18n,
        this.data.tier,
        targetTier,
      );
      if (!confirmed) {
        return;
      }
    }
    this.saving.set(true);
    try {
      const input = {
        entitySlug,
        fieldKey,
        value: raw.value ?? "",
        note: raw.note ?? "",
        tier: targetTier,
        tier3ProjectName: tier3ProjectName || TIER3_DEFAULT_PROJECT_NAME,
        existingSecretId: this.data.secretId,
      };
      try {
        await this.profileService.upsertField(this.data.organizationId, input, this.data.projects);
      } catch (e) {
        if (!(e instanceof ProfileProjectAccessConfirmError)) {
          throw e;
        }
        const confirmed = await confirmProjectAccessGrants(this.dialogs, this.i18n, e.summary);
        if (!confirmed) {
          return;
        }
        await this.profileService.upsertField(
          this.data.organizationId,
          { ...input, confirmedProjectIds: new Set([e.summary.projectId]) },
          this.data.projects,
        );
      }
      toastSuccess(this.toast, this.i18n.t("cwProfileSaved"));
      this.ref.close(true);
    } catch (e) {
      toastError(this.toast, e);
      if (e instanceof ProfileMoveRollbackError && e.needsReload) {
        this.ref.close(true);
      }
    } finally {
      this.saving.set(false);
    }
  }

  static async open(dialogs: DialogService, data: ProfileFieldDialogData): Promise<boolean> {
    const ref = dialogs.open<boolean, ProfileFieldDialogData>(SmProfileFieldDialogComponent, {
      data,
    });
    return (await firstValueFrom(ref.closed)) === true;
  }
}
