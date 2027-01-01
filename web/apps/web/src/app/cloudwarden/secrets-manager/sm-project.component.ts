// Cloudwarden: one Secrets Manager project with its secrets, people and machine accounts
// (web/NOTICE.md).
import { ChangeDetectionStrategy, Component, inject, signal } from "@angular/core";
import { takeUntilDestroyed } from "@angular/core/rxjs-interop";
import { ActivatedRoute, Router, RouterModule } from "@angular/router";
import { combineLatest, distinctUntilChanged, map, of } from "rxjs";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { DialogService, ToastService } from "@bitwarden/components";

import { HeaderModule } from "../../layouts/header/header.module";
import { SharedModule } from "../../shared";

import { SmApiService, SmProject } from "./sm-api.service";
import {
  SmNameDialogComponent,
  confirmDelete,
  reportBulk,
  toastError,
  toastSuccess,
} from "./sm-dialogs";
import { SmPeopleAccessComponent } from "./sm-people-access.component";
import { SmSecretsListComponent } from "./sm-secrets.component";

@Component({
  selector: "cw-sm-project",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    SharedModule,
    HeaderModule,
    RouterModule,
    SmSecretsListComponent,
    SmPeopleAccessComponent,
  ],
  template: `
    <app-header [title]="project()?.name ?? ''">
      @if (project()?.write) {
        <button type="button" bitButton buttonType="secondary" (click)="rename()">
          {{ "cwSmRename" | i18n }}
        </button>
        <button type="button" bitButton buttonType="danger" (click)="remove()">
          {{ "delete" | i18n }}
        </button>
      }
    </app-header>
    <bit-container>
      <a bitLink [routerLink]="['/sm', orgId(), 'projects']" class="tw-mb-3 tw-inline-block">
        <i class="bwi bwi-angle-left" aria-hidden="true"></i>
        {{ "projects" | i18n }}
      </a>
      @if (project(); as p) {
        <bit-tab-group>
          <bit-tab [label]="'secrets' | i18n">
            <cw-sm-secrets-list [organizationId]="orgId()" [projectId]="p.id"></cw-sm-secrets-list>
          </bit-tab>
          <bit-tab [label]="'people' | i18n">
            <cw-sm-people-access
              [organizationId]="orgId()"
              target="projects"
              [targetId]="p.id"
              [canEdit]="p.write"
            ></cw-sm-people-access>
          </bit-tab>
          <bit-tab [label]="'machineAccounts' | i18n">
            @if (machineAccounts().length === 0) {
              <p bitTypography="body1">{{ "cwSmNoMachineAccess" | i18n }}</p>
            } @else {
              <bit-table>
                <ng-container header>
                  <tr>
                    <th bitCell>{{ "name" | i18n }}</th>
                    <th bitCell>{{ "permission" | i18n }}</th>
                  </tr>
                </ng-container>
                <ng-template body>
                  @for (m of machineAccounts(); track m.id) {
                    <tr bitRow>
                      <td bitCell>
                        <a bitLink [routerLink]="['/sm', orgId(), 'machine-accounts', m.id]">
                          {{ m.name }}
                        </a>
                      </td>
                      <td bitCell>
                        {{ (m.write ? "canReadWrite" : "canRead") | i18n }}
                      </td>
                    </tr>
                  }
                </ng-template>
              </bit-table>
            }
            <p bitTypography="body2" class="tw-mt-3 tw-text-muted">
              {{ "cwSmMachineAccessHint" | i18n }}
            </p>
          </bit-tab>
        </bit-tab-group>
      }
    </bit-container>
  `,
})
export class SmProjectComponent {
  private readonly api = inject(SmApiService);
  private readonly dialogs = inject(DialogService);
  private readonly toast = inject(ToastService);
  private readonly i18n = inject(I18nService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  protected readonly orgId = signal("");
  private projectId = "";
  private loadSeq = 0;

  protected readonly project = signal<SmProject | null>(null);
  protected readonly machineAccounts = signal<
    { id: string; name: string; read: boolean; write: boolean }[]
  >([]);

  constructor() {
    const parentOrgId$ = this.route.parent?.paramMap
      ? this.route.parent.paramMap.pipe(map((p) => p.get("organizationId") ?? ""))
      : of(this.route.parent?.snapshot.paramMap.get("organizationId") ?? "");
    const projectId$ = this.route.paramMap
      ? this.route.paramMap.pipe(map((p) => p.get("projectId") ?? ""))
      : of(this.route.snapshot.paramMap.get("projectId") ?? "");
    combineLatest([parentOrgId$, projectId$])
      .pipe(
        distinctUntilChanged(([aOrg, aProj], [bOrg, bProj]) => aOrg === bOrg && aProj === bProj),
        takeUntilDestroyed(),
      )
      .subscribe(([orgId, projectId]) => {
        this.orgId.set(orgId);
        this.projectId = projectId;
        this.project.set(null);
        this.machineAccounts.set([]);
        void this.load(orgId, projectId);
      });
  }

  private async load(orgId: string, projectId: string) {
    const seq = ++this.loadSeq;
    try {
      const [project, machineAccounts] = await Promise.all([
        this.api.getProject(orgId, projectId),
        this.api.getProjectMachineAccounts(orgId, projectId),
      ]);
      if (seq !== this.loadSeq) {
        return;
      }
      this.project.set(project);
      this.machineAccounts.set(machineAccounts);
    } catch (e) {
      if (seq !== this.loadSeq) {
        return;
      }
      toastError(this.toast, e);
      await this.router.navigate(["/sm", orgId, "projects"]);
    }
  }

  protected async rename() {
    const p = this.project();
    if (!p) {
      return;
    }
    const seq = this.loadSeq;
    const orgId = this.orgId();
    const name = await SmNameDialogComponent.open(this.dialogs, {
      title: this.i18n.t("cwSmRename"),
      label: this.i18n.t("projectName"),
      value: p.name,
    });
    if (!name || name === p.name || seq !== this.loadSeq) {
      return;
    }
    try {
      const updated = await this.api.renameProject(orgId, p.id, name);
      if (seq !== this.loadSeq) {
        return;
      }
      this.project.set(updated);
      toastSuccess(this.toast, this.i18n.t("cwSmProjectSaved"));
    } catch (e) {
      if (seq !== this.loadSeq) {
        return;
      }
      toastError(this.toast, e);
    }
  }

  protected async remove() {
    const seq = this.loadSeq;
    const orgId = this.orgId();
    const projectId = this.projectId;
    if (!(await confirmDelete(this.dialogs, this.i18n, this.i18n.t("project"), 1))) {
      return;
    }
    if (seq !== this.loadSeq) {
      return;
    }
    try {
      const results = await this.api.deleteProjects([projectId]);
      if (seq !== this.loadSeq) {
        return;
      }
      if (reportBulk(this.toast, this.i18n, results) === 0) {
        await this.router.navigate(["/sm", orgId, "projects"]);
      }
    } catch (e) {
      if (seq !== this.loadSeq) {
        return;
      }
      toastError(this.toast, e);
    }
  }
}
