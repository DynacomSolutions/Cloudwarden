// Cloudwarden: Secrets Manager secrets list, for the organisation or one project (web/NOTICE.md).
import { DatePipe } from "@angular/common";
import {
  ChangeDetectionStrategy,
  Component,
  effect,
  inject,
  input,
  signal,
  untracked,
  viewChild,
} from "@angular/core";
import { toSignal } from "@angular/core/rxjs-interop";
import { ActivatedRoute, RouterModule } from "@angular/router";
import { distinctUntilChanged, map } from "rxjs";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { FileDownloadService } from "@bitwarden/common/platform/abstractions/file-download/file-download.service";
import { PlatformUtilsService } from "@bitwarden/common/platform/abstractions/platform-utils.service";
import { DialogService, ToastService } from "@bitwarden/components";

import { HeaderModule } from "../../layouts/header/header.module";
import { SharedModule } from "../../shared";

import { SmApiService, SmProject, SmSecretListItem } from "./sm-api.service";
import { confirmDelete, reportBulk, toastError, toastSuccess } from "./sm-dialogs";
import { SmImportDialogComponent } from "./sm-import-dialog.component";
import { SmSecretDialogComponent } from "./sm-secret-dialog.component";
import { SmSelection } from "./sm-selection";

@Component({
  selector: "cw-sm-secrets-list",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SharedModule, DatePipe, RouterModule],
  template: `
    <div class="tw-mb-3 tw-flex tw-items-center tw-gap-3">
      <button
        type="button"
        bitButton
        buttonType="primary"
        (click)="create()"
        data-testid="cw-sm-new-secret"
      >
        <i class="bwi bwi-plus" aria-hidden="true"></i>
        {{ "newSecret" | i18n }}
      </button>
      @if (selection.count() > 0) {
        <span>{{ "cwSmSelected" | i18n: selection.count() }}</span>
        <button type="button" bitButton buttonType="danger" (click)="removeSelected()">
          {{ "delete" | i18n }}
        </button>
      }
    </div>
    @if (loading()) {
      <i class="bwi bwi-spinner bwi-spin" aria-hidden="true"></i>
    } @else if (secrets().length === 0) {
      <div
        class="tw-flex tw-flex-col tw-items-center tw-gap-3 tw-py-12 tw-text-center"
        data-testid="cw-sm-empty"
      >
        <i class="bwi bwi-key bwi-3x tw-text-fg-brand" aria-hidden="true"></i>
        <h2 bitTypography="h3">{{ "cwSmNoSecrets" | i18n }}</h2>
        <p bitTypography="body1">{{ "cwSmNoSecretsDesc" | i18n }}</p>
      </div>
    } @else {
      <bit-table>
        <ng-container header>
          <tr>
            <th bitCell class="tw-w-8">
              <input
                type="checkbox"
                bitCheckbox
                [checked]="selection.allOf(secrets())"
                (change)="selection.toggleAll(secrets())"
                [attr.aria-label]="'all' | i18n"
              />
            </th>
            <th bitCell>{{ "name" | i18n }}</th>
            @if (!projectId()) {
              <th bitCell>{{ "project" | i18n }}</th>
            }
            <th bitCell>{{ "lastEdited" | i18n }}</th>
            <th bitCell class="tw-text-right">{{ "options" | i18n }}</th>
          </tr>
        </ng-container>
        <ng-template body>
          @for (s of secrets(); track s.id) {
            <tr bitRow>
              <td bitCell>
                <input
                  type="checkbox"
                  bitCheckbox
                  [checked]="selection.has(s.id)"
                  (change)="selection.toggle(s.id)"
                  [attr.aria-label]="s.key"
                />
              </td>
              <td bitCell>
                <button type="button" bitLink (click)="open(s)">
                  {{ s.key }}
                </button>
              </td>
              @if (!projectId()) {
                <td bitCell>
                  @if (s.projectId) {
                    <a bitLink [routerLink]="['/sm', organizationId(), 'projects', s.projectId]">
                      {{ s.projectName }}
                    </a>
                  } @else {
                    <span class="tw-text-muted">{{ "cwSmNoProject" | i18n }}</span>
                  }
                </td>
              }
              <td bitCell>{{ s.revisionDate | date: "medium" }}</td>
              <td bitCell class="tw-text-right">
                <button
                  type="button"
                  bitIconButton="bwi-ellipsis-v"
                  [bitMenuTriggerFor]="menu"
                  [label]="'options' | i18n"
                ></button>
                <bit-menu #menu>
                  <button type="button" bitMenuItem (click)="open(s)">
                    {{ (s.write ? "edit" : "view") | i18n }}
                  </button>
                  <button type="button" bitMenuItem (click)="copyValue(s)">
                    {{ "copyValue" | i18n }}
                  </button>
                  @if (s.write) {
                    <button type="button" bitMenuItem (click)="remove([s.id])">
                      <span class="tw-text-danger">{{ "delete" | i18n }}</span>
                    </button>
                  }
                </bit-menu>
              </td>
            </tr>
          }
        </ng-template>
      </bit-table>
    }
  `,
})
export class SmSecretsListComponent {
  readonly organizationId = input.required<string>();
  readonly projectId = input<string | null>(null);

  private readonly api = inject(SmApiService);
  private readonly dialogs = inject(DialogService);
  private readonly toast = inject(ToastService);
  private readonly i18n = inject(I18nService);
  private readonly platform = inject(PlatformUtilsService);

  protected readonly secrets = signal<SmSecretListItem[]>([]);
  protected readonly loading = signal(true);
  protected readonly selection = new SmSelection();
  private projects: SmProject[] = [];
  private admin = false;
  private loadSeq = 0;

  constructor() {
    effect(() => {
      const orgId = this.organizationId();
      const projectId = this.projectId();
      untracked(() => {
        this.secrets.set([]);
        this.projects = [];
        this.admin = false;
        this.selection.clear();
        void this.load(orgId, projectId);
      });
    });
  }

  async load(orgId = this.organizationId(), projectId = this.projectId()) {
    const seq = ++this.loadSeq;
    this.loading.set(true);
    try {
      const [secrets, projects, admin] = await Promise.all([
        this.api.listSecrets(orgId, projectId ?? undefined),
        this.api.listProjects(orgId),
        this.api.isOrgAdmin(orgId),
      ]);
      if (seq !== this.loadSeq) {
        return;
      }
      this.secrets.set(secrets);
      this.projects = projects;
      this.admin = admin;
      this.selection.retain(secrets.map((s) => s.id));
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

  protected async create() {
    if (!this.admin && !this.projects.some((p) => p.write)) {
      toastError(this.toast, new Error(this.i18n.t("cwSmNeedProject")));
      return;
    }
    const seq = this.loadSeq;
    const orgId = this.organizationId();
    const projectId = this.projectId();
    const saved = await SmSecretDialogComponent.open(this.dialogs, {
      organizationId: orgId,
      projectId,
      projects: this.projects,
      allowNoProject: this.admin,
    });
    if (!saved || seq !== this.loadSeq) {
      return;
    }
    await this.load(orgId, projectId);
  }

  protected async open(s: SmSecretListItem) {
    const seq = this.loadSeq;
    const orgId = this.organizationId();
    const projectId = this.projectId();
    const saved = await SmSecretDialogComponent.open(this.dialogs, {
      organizationId: orgId,
      secretId: s.id,
      projects: this.projects,
      allowNoProject: this.admin,
    });
    if (!saved || seq !== this.loadSeq) {
      return;
    }
    await this.load(orgId, projectId);
  }

  protected async copyValue(s: SmSecretListItem) {
    const seq = this.loadSeq;
    const orgId = this.organizationId();
    try {
      const full = await this.api.getSecret(orgId, s.id);
      if (seq !== this.loadSeq) {
        return;
      }
      this.platform.copyToClipboard(full.value);
      toastSuccess(this.toast, this.i18n.t("valueCopied", this.i18n.t("value")));
    } catch (e) {
      if (seq !== this.loadSeq) {
        return;
      }
      toastError(this.toast, e);
    }
  }

  protected removeSelected() {
    return this.remove(this.selection.ids());
  }

  protected async remove(ids: string[]) {
    const seq = this.loadSeq;
    const orgId = this.organizationId();
    const projectId = this.projectId();
    if (!(await confirmDelete(this.dialogs, this.i18n, this.i18n.t("secrets"), ids.length))) {
      return;
    }
    if (seq !== this.loadSeq) {
      return;
    }
    try {
      const results = await this.api.deleteSecrets(ids);
      if (seq !== this.loadSeq) {
        return;
      }
      reportBulk(this.toast, this.i18n, results);
      this.selection.clear();
    } catch (e) {
      if (seq !== this.loadSeq) {
        return;
      }
      toastError(this.toast, e);
    }
    await this.load(orgId, projectId);
  }
}

@Component({
  selector: "cw-sm-secrets-page",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SharedModule, HeaderModule, SmSecretsListComponent],
  template: `
    <app-header>
      <button
        type="button"
        bitButton
        buttonType="secondary"
        (click)="importFile()"
        data-testid="cw-sm-import"
      >
        {{ "cwSmImport" | i18n }}
      </button>
      <button
        type="button"
        bitButton
        buttonType="secondary"
        (click)="exportFile()"
        data-testid="cw-sm-export"
      >
        {{ "cwSmExport" | i18n }}
      </button>
    </app-header>
    <bit-container>
      <cw-sm-secrets-list #secretsList [organizationId]="organizationId()"></cw-sm-secrets-list>
    </bit-container>
  `,
})
export class SmSecretsPageComponent {
  private readonly route = inject(ActivatedRoute);
  protected readonly organizationId = this.route.parent?.paramMap
    ? toSignal(
        this.route.parent.paramMap.pipe(
          map((p) => p.get("organizationId") ?? ""),
          distinctUntilChanged(),
        ),
        {
          initialValue: this.route.parent.snapshot?.paramMap?.get("organizationId") ?? "",
        },
      )
    : signal(this.route.parent?.snapshot?.paramMap?.get("organizationId") ?? "").asReadonly();
  private readonly api = inject(SmApiService);
  private readonly dialogs = inject(DialogService);
  private readonly toast = inject(ToastService);
  private readonly i18n = inject(I18nService);
  private readonly download = inject(FileDownloadService);
  private readonly list = viewChild(SmSecretsListComponent);
  private loadSeq = 0;

  constructor() {
    effect(() => {
      this.organizationId();
      this.loadSeq++;
    });
  }

  protected async importFile() {
    const seq = this.loadSeq;
    const orgId = this.organizationId();
    const admin = await this.api.isOrgAdmin(orgId);
    if (seq !== this.loadSeq) {
      return;
    }
    const imported = await SmImportDialogComponent.open(this.dialogs, {
      organizationId: orgId,
      admin,
    });
    if (!imported || seq !== this.loadSeq) {
      return;
    }
    await this.list()?.load(orgId);
  }

  /** Writes the decrypted projects and secrets the caller can read as a JSON file. */
  protected async exportFile() {
    const seq = this.loadSeq;
    const orgId = this.organizationId();
    try {
      const file = await this.api.exportAll(orgId);
      if (seq !== this.loadSeq) {
        return;
      }
      const stamp = new Date().toISOString().slice(0, 10);
      this.download.download({
        fileName: `secrets-manager-export-${stamp}.json`,
        blobData: JSON.stringify(file, null, 2),
        blobOptions: { type: "application/json" },
      });
      toastSuccess(this.toast, this.i18n.t("cwSmExportDone", String(file.secrets.length)));
    } catch (e) {
      if (seq !== this.loadSeq) {
        return;
      }
      toastError(this.toast, e);
    }
  }
}
