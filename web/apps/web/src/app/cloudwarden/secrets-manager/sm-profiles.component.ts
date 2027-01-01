// Cloudwarden: Entity & Owner Profiles page backed by zero-knowledge Secrets Manager projects.
import { ChangeDetectionStrategy, Component, computed, inject, signal } from "@angular/core";
import { takeUntilDestroyed } from "@angular/core/rxjs-interop";
import { ActivatedRoute, RouterModule } from "@angular/router";
import { distinctUntilChanged, map } from "rxjs";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { PlatformUtilsService } from "@bitwarden/common/platform/abstractions/platform-utils.service";
import { DialogService, ToastService } from "@bitwarden/components";

import { HeaderModule } from "../../layouts/header/header.module";
import { SharedModule } from "../../shared";

import { SmProject } from "./sm-api.service";
import { SmNameDialogComponent, confirmDelete, toastError, toastSuccess } from "./sm-dialogs";
import {
  SmProfileFieldDialogComponent,
  confirmProjectAccessGrants,
  confirmTierDowngrade,
} from "./sm-profile-field-dialog.component";
import {
  ProfileMoveRollbackError,
  ProfileProjectAccessConfirmError,
  SmProfileService,
} from "./sm-profile.service";
import {
  ProfileFieldRecord,
  ProfileTemplateField,
  ProfileTier,
  ProfileTierFilter,
  TIER1_PROJECT_NAME,
  TIER2_PROJECT_NAME,
  TIER3_DEFAULT_PROJECT_NAME,
  countProfileTiers,
  filterProfileFields,
  findTemplateField,
  humanizeSlug,
  isDowngradeTierMove,
  listEntitySlugs,
  normalizeProfileSegment,
  shouldMaskTierByDefault,
  templateFieldsForEntity,
  tierBadgeClasses,
  tierBadgeI18nKey,
} from "./sm-profiles";

@Component({
  selector: "cw-sm-profiles",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SharedModule, HeaderModule, RouterModule],
  template: `
    <app-header [title]="'cwProfilePageTitle' | i18n">
      <button
        type="button"
        bitButton
        buttonType="secondary"
        (click)="promptNewEntity()"
        data-testid="cw-profile-new-entity"
      >
        <i class="bwi bwi-plus" aria-hidden="true"></i>
        {{ "cwProfileAddEntity" | i18n }}
      </button>
      <button
        type="button"
        bitButton
        buttonType="primary"
        (click)="addCustomField()"
        data-testid="cw-profile-add-field"
      >
        <i class="bwi bwi-plus" aria-hidden="true"></i>
        {{ "cwProfileAddField" | i18n }}
      </button>
    </app-header>

    <bit-container>
      <div class="tw-min-w-0 tw-overflow-x-clip">
        <bit-callout type="info" class="tw-mb-4">
          <div class="tw-min-w-0 tw-break-words">
            {{ "cwProfileZeroKnowledgeDesc" | i18n }}
          </div>
          <div class="tw-mt-2 tw-flex tw-flex-wrap tw-gap-2 tw-text-xs">
            <span
              class="tw-inline-flex tw-items-center tw-rounded-lg tw-px-2 tw-py-1 tw-font-medium"
              [class]="badgeClass('tier1')"
            >
              {{ "cwProfileTier1Badge" | i18n }}:
              <code class="tw-ml-1 tw-font-mono">{{ tier1Project }}</code>
            </span>
            <span
              class="tw-inline-flex tw-items-center tw-rounded-lg tw-px-2 tw-py-1 tw-font-medium"
              [class]="badgeClass('tier2')"
            >
              {{ "cwProfileTier2Badge" | i18n }}:
              <code class="tw-ml-1 tw-font-mono">{{ tier2Project }}</code>
            </span>
            <span
              class="tw-inline-flex tw-items-center tw-rounded-lg tw-px-2 tw-py-1 tw-font-medium"
              [class]="badgeClass('tier3')"
            >
              {{ "cwProfileTier3Badge" | i18n }}:
              <code class="tw-ml-1 tw-font-mono">{{ tier3DefaultProject }}</code>
            </span>
          </div>
        </bit-callout>

        <!-- Entity switcher -->
        <div
          class="tw-mb-4 tw-flex tw-flex-wrap tw-items-center tw-gap-2"
          role="tablist"
          [attr.aria-label]="'cwProfileEntitySwitcher' | i18n"
        >
          @for (slug of entitySlugs(); track slug) {
            <button
              type="button"
              bitButton
              [buttonType]="selectedEntity() === slug ? 'primary' : 'secondary'"
              role="tab"
              [attr.aria-selected]="selectedEntity() === slug"
              (click)="selectEntity(slug)"
              [attr.data-testid]="'cw-profile-entity-' + slug"
              class="tw-min-w-0 tw-max-w-full tw-break-words"
            >
              <i
                class="bwi"
                [class.bwi-business]="slug === 'company'"
                [class.bwi-user]="slug === 'owner'"
                [class.bwi-collection]="slug !== 'company' && slug !== 'owner'"
                aria-hidden="true"
              ></i>
              {{ entityLabel(slug) }}
            </button>
          }
        </div>

        <!-- Tier filter -->
        <div
          class="tw-mb-5 tw-flex tw-flex-wrap tw-items-center tw-gap-2"
          role="group"
          [attr.aria-label]="'cwProfileTierFilter' | i18n"
        >
          <button
            type="button"
            bitButton
            [buttonType]="tierFilter() === 'all' ? 'primary' : 'secondary'"
            (click)="tierFilter.set('all')"
            data-testid="cw-profile-filter-all"
          >
            {{ "cwProfileFilterAll" | i18n }} ({{ tierCounts().all }})
          </button>
          <button
            type="button"
            bitButton
            [buttonType]="tierFilter() === 'tier1' ? 'primary' : 'secondary'"
            (click)="tierFilter.set('tier1')"
            data-testid="cw-profile-filter-tier1"
          >
            {{ "cwProfileFilterTier1" | i18n }} ({{ tierCounts().tier1 }})
          </button>
          <button
            type="button"
            bitButton
            [buttonType]="tierFilter() === 'tier2' ? 'primary' : 'secondary'"
            (click)="tierFilter.set('tier2')"
            data-testid="cw-profile-filter-tier2"
          >
            {{ "cwProfileFilterTier2" | i18n }} ({{ tierCounts().tier2 }})
          </button>
          <button
            type="button"
            bitButton
            [buttonType]="tierFilter() === 'tier3' ? 'primary' : 'secondary'"
            (click)="tierFilter.set('tier3')"
            data-testid="cw-profile-filter-tier3"
          >
            {{ "cwProfileFilterTier3" | i18n }} ({{ tierCounts().tier3 }})
          </button>
        </div>

        <!-- Quick-add structured templates -->
        @if (missingTemplates().length > 0) {
          <section
            class="tw-mb-6 tw-rounded-lg tw-border tw-border-solid tw-border-secondary-300 tw-bg-background-alt tw-p-4"
            data-testid="cw-profile-templates"
          >
            <h2 bitTypography="h4" class="tw-mb-1">
              {{ "cwProfileQuickAddTitle" | i18n }}
            </h2>
            <p bitTypography="body2" class="tw-mb-3 tw-text-muted">
              {{ "cwProfileQuickAddDesc" | i18n }}
            </p>
            <div class="tw-flex tw-flex-wrap tw-gap-2">
              @for (tpl of missingTemplates(); track tpl.fieldKey) {
                <button
                  type="button"
                  bitButton
                  buttonType="secondary"
                  (click)="addFromTemplate(tpl)"
                  [attr.data-testid]="'cw-profile-tpl-' + tpl.fieldKey"
                  class="tw-min-w-0 tw-max-w-full tw-break-words tw-text-left"
                >
                  <i class="bwi bwi-plus" aria-hidden="true"></i>
                  {{ tpl.labelKey | i18n }}
                  <span
                    class="tw-ml-1 tw-inline-block tw-rounded-lg tw-px-1.5 tw-py-0.5 tw-text-xs"
                    [class]="badgeClass(tpl.defaultTier)"
                  >
                    {{ badgeKey(tpl.defaultTier) | i18n }}
                  </span>
                </button>
              }
            </div>
          </section>
        }

        <!-- Profile fields list -->
        @if (loading()) {
          <div class="tw-py-8 tw-text-center">
            <i class="bwi bwi-spinner bwi-spin" aria-hidden="true"></i>
          </div>
        } @else if (visibleRecords().length === 0) {
          <div
            class="tw-flex tw-flex-col tw-items-center tw-gap-3 tw-rounded-lg tw-border tw-border-solid tw-border-secondary-300 tw-bg-background-alt tw-px-4 tw-py-12 tw-text-center"
            data-testid="cw-profile-empty"
          >
            <i class="bwi bwi-id-card bwi-3x tw-text-primary-600" aria-hidden="true"></i>
            <h2 bitTypography="h3">{{ "cwProfileEmptyTitle" | i18n }}</h2>
            <p bitTypography="body1" class="tw-max-w-xl tw-break-words tw-text-muted">
              {{ "cwProfileEmptyDesc" | i18n }}
            </p>
            <button type="button" bitButton buttonType="primary" (click)="addCustomField()">
              {{ "cwProfileAddField" | i18n }}
            </button>
          </div>
        } @else {
          <div class="tw-grid tw-grid-cols-1 tw-gap-3" data-testid="cw-profile-records">
            @for (rec of visibleRecords(); track rec.secretId) {
              <article
                class="tw-min-w-0 tw-rounded-lg tw-border tw-border-solid tw-border-secondary-300 tw-bg-background tw-p-4"
                [attr.data-testid]="'cw-profile-row-' + rec.fieldKey"
              >
                <div
                  class="tw-flex tw-flex-col tw-gap-3 md:tw-flex-row md:tw-items-start md:tw-justify-between"
                >
                  <div class="tw-min-w-0 tw-flex-1">
                    <div class="tw-flex tw-flex-wrap tw-items-center tw-gap-2">
                      <h3 bitTypography="h4" class="tw-m-0 tw-min-w-0 tw-break-words">
                        {{ fieldLabel(rec) }}
                      </h3>
                      <span
                        class="tw-inline-flex tw-items-center tw-rounded-lg tw-px-2 tw-py-0.5 tw-text-xs tw-font-semibold"
                        [class]="badgeClass(rec.tier)"
                        [attr.data-testid]="'cw-profile-badge-' + rec.fieldKey"
                      >
                        {{ badgeKey(rec.tier) | i18n }}
                      </span>
                    </div>
                    <p
                      class="tw-mt-1 tw-mb-2 tw-break-all tw-font-mono tw-text-xs tw-text-muted"
                    >
                      {{ rec.key }}
                      @if (rec.projectName) {
                        <span> · {{ rec.projectName }}</span>
                      }
                    </p>

                    <div
                      class="tw-min-w-0 tw-rounded-lg tw-border tw-border-solid tw-border-secondary-100 tw-bg-background-alt tw-px-3 tw-py-2"
                    >
                      @if (isRevealed(rec)) {
                        <span
                          class="tw-block tw-whitespace-pre-wrap tw-break-words tw-font-mono tw-text-sm"
                          [attr.data-testid]="'cw-profile-value-' + rec.fieldKey"
                        >
                          {{ revealedValues()[rec.secretId] }}
                        </span>
                      } @else {
                        <span
                          class="tw-block tw-font-mono tw-text-sm tw-tracking-widest tw-text-muted"
                          [attr.data-testid]="'cw-profile-masked-' + rec.fieldKey"
                        >
                          ••••••••••••
                        </span>
                      }
                    </div>
                  </div>

                  <div class="tw-flex tw-flex-wrap tw-items-center tw-gap-2 md:tw-justify-end">
                    <select
                      #tierSelect
                      class="tw-rounded-lg tw-border tw-border-solid tw-border-secondary-300 tw-bg-background tw-px-2.5 tw-py-1.5 tw-text-sm tw-text-main"
                      [value]="rec.tier"
                      (change)="changeTier(rec, $any($event.target).value, tierSelect)"
                      [disabled]="!rec.write || busyIds().has(rec.secretId)"
                      [attr.aria-label]="'cwProfileChangeTier' | i18n"
                      [attr.data-testid]="'cw-profile-tier-select-' + rec.fieldKey"
                    >
                      <option value="tier1">{{ "cwProfileTier1Badge" | i18n }}</option>
                      <option value="tier2">{{ "cwProfileTier2Badge" | i18n }}</option>
                      <option value="tier3">{{ "cwProfileTier3Badge" | i18n }}</option>
                    </select>

                    <button
                      type="button"
                      [bitIconButton]="isRevealed(rec) ? 'bwi-eye-slash' : 'bwi-eye'"
                      [label]="
                        (isRevealed(rec) ? 'cwProfileHideValue' : 'cwProfileRevealValue') | i18n
                      "
                      [disabled]="busyIds().has(rec.secretId)"
                      (click)="toggleReveal(rec)"
                      [attr.data-testid]="'cw-profile-reveal-' + rec.fieldKey"
                    ></button>

                    <button
                      type="button"
                      bitIconButton="bwi-clone"
                      [label]="'copyValue' | i18n"
                      [disabled]="busyIds().has(rec.secretId)"
                      (click)="copyValue(rec)"
                    ></button>

                    @if (rec.write) {
                      <button
                        type="button"
                        bitIconButton="bwi-pencil"
                        [label]="'edit' | i18n"
                        [disabled]="busyIds().has(rec.secretId)"
                        (click)="editField(rec)"
                        [attr.data-testid]="'cw-profile-edit-' + rec.fieldKey"
                      ></button>
                      <button
                        type="button"
                        bitIconButton="bwi-trash"
                        [label]="'delete' | i18n"
                        [disabled]="busyIds().has(rec.secretId)"
                        (click)="deleteField(rec)"
                        [attr.data-testid]="'cw-profile-delete-' + rec.fieldKey"
                      ></button>
                    }
                  </div>
                </div>
              </article>
            }
          </div>
        }
      </div>
    </bit-container>
  `,
})
export class SmProfilesComponent {
  private readonly profileService = inject(SmProfileService);
  private readonly dialogs = inject(DialogService);
  private readonly toast = inject(ToastService);
  private readonly i18n = inject(I18nService);
  private readonly platform = inject(PlatformUtilsService);
  private readonly route = inject(ActivatedRoute);
  private orgId = "";
  private loadSeq = 0;

  protected readonly tier1Project = TIER1_PROJECT_NAME;
  protected readonly tier2Project = TIER2_PROJECT_NAME;
  protected readonly tier3DefaultProject = TIER3_DEFAULT_PROJECT_NAME;

  protected readonly loading = signal(true);
  protected readonly projects = signal<SmProject[]>([]);
  protected readonly records = signal<ProfileFieldRecord[]>([]);
  protected readonly customEntities = signal<string[]>([]);
  protected readonly selectedEntity = signal<string>("company");
  protected readonly tierFilter = signal<ProfileTierFilter>("all");
  protected readonly revealedValues = signal<Record<string, string>>({});
  protected readonly revealedIds = signal<Set<string>>(new Set());
  protected readonly busyIds = signal<Set<string>>(new Set());

  protected readonly entitySlugs = computed(() => {
    const base = listEntitySlugs(this.records());
    const merged = new Set([...base, ...this.customEntities()]);
    return [...merged];
  });

  protected readonly tierCounts = computed(() =>
    countProfileTiers(this.records(), this.selectedEntity()),
  );

  protected readonly visibleRecords = computed(() =>
    filterProfileFields(this.records(), this.selectedEntity(), this.tierFilter()),
  );

  protected readonly missingTemplates = computed(() => {
    const slug = this.selectedEntity();
    const existingKeys = new Set(
      this.records()
        .filter((r) => r.entitySlug === slug)
        .map((r) => r.fieldKey),
    );
    return templateFieldsForEntity(slug).filter((t) => !existingKeys.has(t.fieldKey));
  });

  constructor() {
    const parent = this.route.parent;
    if (parent?.paramMap) {
      parent.paramMap
        .pipe(
          map((p) => p.get("organizationId") ?? ""),
          distinctUntilChanged(),
          takeUntilDestroyed(),
        )
        .subscribe((orgId) => {
          this.orgId = orgId;
          this.resetForOrgSwitch();
          void this.load();
        });
    } else {
      this.orgId = parent?.snapshot.paramMap.get("organizationId") ?? "";
      void this.load();
    }
  }

  private resetForOrgSwitch() {
    this.projects.set([]);
    this.records.set([]);
    this.customEntities.set([]);
    this.selectedEntity.set("company");
    this.tierFilter.set("all");
    this.revealedValues.set({});
    this.revealedIds.set(new Set());
    this.busyIds.set(new Set());
  }

  protected async load() {
    const seq = ++this.loadSeq;
    const orgId = this.orgId;
    this.loading.set(true);
    try {
      const snapshot = await this.profileService.loadProfiles(orgId);
      if (seq !== this.loadSeq) {
        return;
      }
      this.projects.set(snapshot.projects);
      this.records.set(snapshot.records);
      await this.loadTier1Previews(snapshot.records, seq, orgId);
    } catch (e) {
      if (seq !== this.loadSeq) {
        return;
      }
      toastError(this.toast, e);
    } finally {
      if (seq === this.loadSeq) {
        this.loading.set(false);
      }
    }
  }

  /** Tier 1 values are public and unmasked by default, so decrypt them on load. */
  private async loadTier1Previews(
    records: readonly ProfileFieldRecord[],
    seq: number,
    orgId: string,
  ) {
    const tier1Records = records.filter((r) => !shouldMaskTierByDefault(r.tier));
    if (tier1Records.length === 0) {
      return;
    }
    const entries = await Promise.all(
      tier1Records.map(async (rec) => {
        try {
          const full = await this.profileService.getFieldSecret(orgId, rec.secretId);
          return [rec.secretId, full.value] as const;
        } catch {
          return null;
        }
      }),
    );
    if (seq !== this.loadSeq) {
      return;
    }
    const values = { ...this.revealedValues() };
    const nextRevealed = new Set(this.revealedIds());
    for (const entry of entries) {
      if (entry) {
        values[entry[0]] = entry[1];
        nextRevealed.add(entry[0]);
      }
    }
    this.revealedValues.set(values);
    this.revealedIds.set(nextRevealed);
  }

  protected selectEntity(slug: string) {
    this.selectedEntity.set(slug);
  }

  protected entityLabel(slug: string): string {
    if (slug === "company") {
      return this.i18n.t("cwProfileEntityCompany");
    }
    if (slug === "owner") {
      return this.i18n.t("cwProfileEntityOwner");
    }
    return humanizeSlug(slug);
  }

  protected fieldLabel(rec: ProfileFieldRecord): string {
    const tpl = findTemplateField(rec.entitySlug, rec.fieldKey);
    return tpl ? this.i18n.t(tpl.labelKey) : humanizeSlug(rec.fieldKey);
  }

  protected badgeKey(tier: ProfileTier): string {
    return tierBadgeI18nKey(tier);
  }

  protected badgeClass(tier: ProfileTier): string {
    return tierBadgeClasses(tier);
  }

  protected isRevealed(rec: ProfileFieldRecord): boolean {
    return this.revealedIds().has(rec.secretId) && rec.secretId in this.revealedValues();
  }

  protected async toggleReveal(rec: ProfileFieldRecord) {
    if (this.isRevealed(rec)) {
      this.clearRevealed(rec.secretId);
      return;
    }
    const seq = this.loadSeq;
    const orgId = this.orgId;
    await this.withBusy(rec.secretId, async () => {
      try {
        let val = this.revealedValues()[rec.secretId];
        if (val === undefined) {
          const full = await this.profileService.getFieldSecret(orgId, rec.secretId);
          if (seq !== this.loadSeq) {
            return;
          }
          val = full.value;
          this.revealedValues.set({ ...this.revealedValues(), [rec.secretId]: val });
        }
        if (seq !== this.loadSeq) {
          return;
        }
        const next = new Set(this.revealedIds());
        next.add(rec.secretId);
        this.revealedIds.set(next);
      } catch (e) {
        if (seq !== this.loadSeq) {
          return;
        }
        toastError(this.toast, e);
      }
    });
  }

  protected async copyValue(rec: ProfileFieldRecord) {
    const seq = this.loadSeq;
    const orgId = this.orgId;
    await this.withBusy(rec.secretId, async () => {
      try {
        const cached = this.revealedValues()[rec.secretId];
        const value =
          cached !== undefined
            ? cached
            : (await this.profileService.getFieldSecret(orgId, rec.secretId)).value;
        if (seq !== this.loadSeq) {
          return;
        }
        this.platform.copyToClipboard(value);
        toastSuccess(this.toast, this.i18n.t("valueCopied", this.fieldLabel(rec)));
      } catch (e) {
        if (seq !== this.loadSeq) {
          return;
        }
        toastError(this.toast, e);
      }
    });
  }

  protected async addFromTemplate(tpl: ProfileTemplateField) {
    const seq = this.loadSeq;
    const orgId = this.orgId;
    const projects = this.projects();
    const saved = await SmProfileFieldDialogComponent.open(this.dialogs, {
      organizationId: orgId,
      projects,
      entitySlug: tpl.entitySlug,
      fieldKey: tpl.fieldKey,
      fieldLabel: this.i18n.t(tpl.labelKey),
      placeholder: this.i18n.t(tpl.placeholderKey),
      tier: tpl.defaultTier,
      multiline: tpl.multiline,
      lockEntityAndField: true,
    });
    if (!saved || seq !== this.loadSeq) {
      return;
    }
    await this.load();
  }

  protected async addCustomField() {
    const seq = this.loadSeq;
    const orgId = this.orgId;
    const projects = this.projects();
    const saved = await SmProfileFieldDialogComponent.open(this.dialogs, {
      organizationId: orgId,
      projects,
      entitySlug: this.selectedEntity(),
      tier: this.tierFilter() === "all" ? "tier2" : (this.tierFilter() as ProfileTier),
    });
    if (!saved || seq !== this.loadSeq) {
      return;
    }
    await this.load();
  }

  protected async editField(rec: ProfileFieldRecord) {
    const seq = this.loadSeq;
    const orgId = this.orgId;
    const projects = this.projects();
    await this.withBusy(rec.secretId, async () => {
      try {
        const full = await this.profileService.getFieldSecret(orgId, rec.secretId);
        if (seq !== this.loadSeq) {
          return;
        }
        const tpl = findTemplateField(rec.entitySlug, rec.fieldKey);
        const saved = await SmProfileFieldDialogComponent.open(this.dialogs, {
          organizationId: orgId,
          projects,
          entitySlug: rec.entitySlug,
          fieldKey: rec.fieldKey,
          fieldLabel: tpl ? this.i18n.t(tpl.labelKey) : humanizeSlug(rec.fieldKey),
          placeholder: tpl ? this.i18n.t(tpl.placeholderKey) : "",
          value: full.value,
          note: full.note,
          tier: rec.tier,
          tier3ProjectName: rec.tier === "tier3" ? (rec.projectName ?? undefined) : undefined,
          secretId: rec.secretId,
          multiline: tpl?.multiline,
          lockEntityAndField: true,
        });
        if (!saved || seq !== this.loadSeq) {
          return;
        }
        this.clearRevealed(rec.secretId);
        await this.load();
      } catch (e) {
        if (seq !== this.loadSeq) {
          return;
        }
        toastError(this.toast, e);
      }
    });
  }

  protected async changeTier(
    rec: ProfileFieldRecord,
    targetTier: ProfileTier,
    selectEl?: HTMLSelectElement,
  ) {
    if (targetTier === rec.tier) {
      return;
    }
    const seq = this.loadSeq;
    const orgId = this.orgId;
    const projects = this.projects();
    if (isDowngradeTierMove(rec.tier, targetTier)) {
      const confirmed = await confirmTierDowngrade(
        this.dialogs,
        this.i18n,
        rec.tier,
        targetTier,
      );
      if (seq !== this.loadSeq) {
        return;
      }
      if (!confirmed) {
        if (selectEl) {
          selectEl.value = rec.tier;
        }
        return;
      }
    }
    await this.withBusy(rec.secretId, async () => {
      try {
        let result;
        try {
          result = await this.profileService.moveFieldTier(
            orgId,
            rec.secretId,
            targetTier,
            projects,
          );
          if (seq !== this.loadSeq) {
            return;
          }
        } catch (e) {
          if (seq !== this.loadSeq) {
            return;
          }
          if (!(e instanceof ProfileProjectAccessConfirmError)) {
            throw e;
          }
          const confirmed = await confirmProjectAccessGrants(this.dialogs, this.i18n, e.summary);
          if (seq !== this.loadSeq) {
            return;
          }
          if (!confirmed) {
            if (selectEl) {
              selectEl.value = rec.tier;
            }
            return;
          }
          result = await this.profileService.moveFieldTier(
            orgId,
            rec.secretId,
            targetTier,
            projects,
            undefined,
            new Set([e.summary.projectId]),
          );
          if (seq !== this.loadSeq) {
            return;
          }
        }
        if (result.moved) {
          this.clearRevealed(rec.secretId);
          toastSuccess(
            this.toast,
            this.i18n.t("cwProfileTierMoved", this.i18n.t(this.badgeKey(targetTier))),
          );
          await this.load();
        } else if (selectEl) {
          selectEl.value = rec.tier;
        }
      } catch (e) {
        if (seq !== this.loadSeq) {
          return;
        }
        if (selectEl) {
          selectEl.value = rec.tier;
        }
        toastError(this.toast, e);
        if (e instanceof ProfileMoveRollbackError && e.needsReload) {
          await this.load();
        }
      }
    });
  }

  protected async deleteField(rec: ProfileFieldRecord) {
    const seq = this.loadSeq;
    const confirmed = await confirmDelete(this.dialogs, this.i18n, this.fieldLabel(rec), 1);
    if (!confirmed || seq !== this.loadSeq) {
      return;
    }
    await this.withBusy(rec.secretId, async () => {
      try {
        await this.profileService.deleteField(rec.secretId);
        if (seq !== this.loadSeq) {
          return;
        }
        this.clearRevealed(rec.secretId);
        toastSuccess(this.toast, this.i18n.t("cwProfileDeleted"));
        await this.load();
      } catch (e) {
        if (seq !== this.loadSeq) {
          return;
        }
        toastError(this.toast, e);
      }
    });
  }

  protected async promptNewEntity() {
    const seq = this.loadSeq;
    const raw = await SmNameDialogComponent.open(this.dialogs, {
      title: this.i18n.t("cwProfileAddEntity"),
      label: this.i18n.t("cwProfileEntitySlug"),
    });
    if (!raw || seq !== this.loadSeq) {
      return;
    }
    this.addEntitySlug(raw);
  }

  protected addEntitySlug(slug: string) {
    const normalized = normalizeProfileSegment(slug);
    if (!normalized) {
      toastError(this.toast, new Error(this.i18n.t("cwProfileInvalidEntitySlug")));
      return;
    }
    if (!this.entitySlugs().includes(normalized)) {
      this.customEntities.set([...this.customEntities(), normalized]);
    }
    this.selectedEntity.set(normalized);
  }

  private clearRevealed(secretId: string) {
    const nextIds = new Set(this.revealedIds());
    nextIds.delete(secretId);
    this.revealedIds.set(nextIds);
    if (secretId in this.revealedValues()) {
      const nextValues = { ...this.revealedValues() };
      delete nextValues[secretId];
      this.revealedValues.set(nextValues);
    }
  }

  private async withBusy(id: string, fn: () => Promise<void>) {
    const next = new Set(this.busyIds());
    next.add(id);
    this.busyIds.set(next);
    try {
      await fn();
    } finally {
      const done = new Set(this.busyIds());
      done.delete(id);
      this.busyIds.set(done);
    }
  }
}
