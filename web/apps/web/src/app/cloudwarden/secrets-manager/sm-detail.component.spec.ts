import { NO_ERRORS_SCHEMA } from "@angular/core";
import { ComponentFixture, TestBed } from "@angular/core/testing";
import { provideNoopAnimations } from "@angular/platform-browser/animations";
import { ActivatedRoute, Router, convertToParamMap, provideRouter } from "@angular/router";
import { mock } from "jest-mock-extended";
import { BehaviorSubject } from "rxjs";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { PlatformUtilsService } from "@bitwarden/common/platform/abstractions/platform-utils.service";
import { DialogService, ToastService } from "@bitwarden/components";

import { HeaderModule } from "../../layouts/header/header.module";

import {
  SmAccessToken,
  SmApiService,
  SmMachineAccount,
  SmProject,
  SmProjectGrant,
} from "./sm-api.service";
import { SmNameDialogComponent } from "./sm-dialogs";
import { SmMachineAccountComponent } from "./sm-machine-account.component";
import { SmProjectComponent } from "./sm-project.component";

const ORG_A = "00000000-0000-4000-8000-000000000001";
const ORG_B = "00000000-0000-4000-8000-000000000002";

const makeProject = (id: string, name: string): SmProject => ({
  id,
  name,
  creationDate: "2026-01-01",
  revisionDate: "2026-01-02",
  read: true,
  write: true,
});

const makeAccount = (id: string, name: string): SmMachineAccount => ({
  id,
  name,
  creationDate: "2026-01-01",
  revisionDate: "2026-01-02",
  accessToSecrets: 0,
});

describe("Secrets Manager detail org-switch guards", () => {
  let api: ReturnType<typeof mock<SmApiService>>;
  let dialogs: ReturnType<typeof mock<DialogService>>;
  let toast: ReturnType<typeof mock<ToastService>>;
  let router: Router;
  let parentParamMap$: BehaviorSubject<ReturnType<typeof convertToParamMap>>;
  let paramMap$: BehaviorSubject<ReturnType<typeof convertToParamMap>>;

  async function settle(fixture: ComponentFixture<unknown>) {
    fixture.detectChanges();
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r));
    }
    fixture.detectChanges();
  }

  beforeEach(() => {
    api = mock<SmApiService>();
    api.listSecrets.mockResolvedValue([]);
    api.listProjects.mockResolvedValue([]);
    api.isOrgAdmin.mockResolvedValue(true);
    api.getPeoplePolicies.mockResolvedValue([]);
    api.peopleGrantees.mockResolvedValue([]);
    api.listMachineAccountEvents.mockResolvedValue({ events: [], continuationToken: null });
    dialogs = mock<DialogService>();
    toast = mock<ToastService>();
    parentParamMap$ = new BehaviorSubject(convertToParamMap({ organizationId: ORG_A }));
    paramMap$ = new BehaviorSubject(
      convertToParamMap({ projectId: "proj-a", machineAccountId: "ma-a" }),
    );
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe("SmProjectComponent", () => {
    async function render() {
      TestBed.overrideComponent(SmProjectComponent, {
        remove: { imports: [HeaderModule] },
        add: { schemas: [NO_ERRORS_SCHEMA] },
      });
      TestBed.overrideProvider(DialogService, { useValue: dialogs });
      await TestBed.configureTestingModule({
        imports: [SmProjectComponent],
        providers: [
          provideRouter([]),
          provideNoopAnimations(),
          { provide: SmApiService, useValue: api },
          { provide: DialogService, useValue: dialogs },
          { provide: ToastService, useValue: toast },
          { provide: PlatformUtilsService, useValue: mock<PlatformUtilsService>() },
          { provide: I18nService, useValue: { t: (k: string, ...a: string[]) => [k, ...a].join(" ") } },
          {
            provide: ActivatedRoute,
            useValue: {
              parent: {
                paramMap: parentParamMap$.asObservable(),
                snapshot: { paramMap: parentParamMap$.value },
              },
              paramMap: paramMap$.asObservable(),
              snapshot: { paramMap: paramMap$.value },
            },
          },
        ],
      }).compileComponents();
      router = TestBed.inject(Router);
      jest.spyOn(router, "navigate").mockResolvedValue(true);
      const fixture = TestBed.createComponent(SmProjectComponent);
      return fixture;
    }

    it("aborts delete when org changes while confirm dialog is open", async () => {
      api.getProject.mockImplementation((_orgId, id) =>
        Promise.resolve(makeProject(id, id === "proj-a" ? "Org A" : "Org B")),
      );
      api.getProjectMachineAccounts.mockResolvedValue([]);

      let resolveConfirm!: (value: boolean) => void;
      dialogs.openSimpleDialog.mockImplementationOnce(
        () => new Promise((r) => (resolveConfirm = r)),
      );

      const fixture = await render();
      await settle(fixture);
      const c = fixture.componentInstance as any;

      const removePromise = c.remove();
      parentParamMap$.next(convertToParamMap({ organizationId: ORG_B }));
      paramMap$.next(convertToParamMap({ projectId: "proj-b" }));
      await settle(fixture);

      resolveConfirm(true);
      await removePromise;

      expect(api.deleteProjects).not.toHaveBeenCalled();
      expect(router.navigate).not.toHaveBeenCalled();
    });

    it("discards late rename response after org switch", async () => {
      api.getProject.mockImplementation((_orgId, id) =>
        Promise.resolve(makeProject(id, id === "proj-a" ? "Org A" : "Org B")),
      );
      api.getProjectMachineAccounts.mockResolvedValue([]);
      jest.spyOn(SmNameDialogComponent, "open").mockResolvedValueOnce("Org A Renamed");

      let resolveRename!: (value: SmProject) => void;
      api.renameProject.mockImplementationOnce(() => new Promise((r) => (resolveRename = r)));

      const fixture = await render();
      await settle(fixture);
      const c = fixture.componentInstance as any;

      const renamePromise = c.rename();
      await new Promise((r) => setTimeout(r));
      expect(api.renameProject).toHaveBeenCalledWith(ORG_A, "proj-a", "Org A Renamed");
      toast.showToast.mockClear();

      parentParamMap$.next(convertToParamMap({ organizationId: ORG_B }));
      paramMap$.next(convertToParamMap({ projectId: "proj-b" }));
      await settle(fixture);

      resolveRename(makeProject("proj-a", "Org A Renamed"));
      await renamePromise;

      expect(c.project()?.id).toBe("proj-b");
      expect(c.project()?.name).toBe("Org B");
      expect(toast.showToast).not.toHaveBeenCalled();
    });
  });

  describe("SmMachineAccountComponent", () => {
    async function render() {
      TestBed.overrideComponent(SmMachineAccountComponent, {
        remove: { imports: [HeaderModule] },
        add: { schemas: [NO_ERRORS_SCHEMA] },
      });
      TestBed.overrideProvider(DialogService, { useValue: dialogs });
      await TestBed.configureTestingModule({
        imports: [SmMachineAccountComponent],
        providers: [
          provideRouter([]),
          provideNoopAnimations(),
          { provide: SmApiService, useValue: api },
          { provide: DialogService, useValue: dialogs },
          { provide: ToastService, useValue: toast },
          { provide: PlatformUtilsService, useValue: mock<PlatformUtilsService>() },
          { provide: I18nService, useValue: { t: (k: string, ...a: string[]) => [k, ...a].join(" ") } },
          {
            provide: ActivatedRoute,
            useValue: {
              parent: {
                paramMap: parentParamMap$.asObservable(),
                snapshot: { paramMap: parentParamMap$.value },
              },
              paramMap: paramMap$.asObservable(),
              snapshot: { paramMap: paramMap$.value },
            },
          },
        ],
      }).compileComponents();
      router = TestBed.inject(Router);
      jest.spyOn(router, "navigate").mockResolvedValue(true);
      const fixture = TestBed.createComponent(SmMachineAccountComponent);
      return fixture;
    }

    it("aborts revoke and delete when org changes while confirm dialog is open", async () => {
      api.getMachineAccount.mockImplementation((_orgId, id) =>
        Promise.resolve(makeAccount(id, id === "ma-a" ? "Bot A" : "Bot B")),
      );
      api.listAccessTokens.mockResolvedValue([]);
      api.getProjectGrants.mockResolvedValue([]);
      api.listProjects.mockResolvedValue([]);

      const fixture = await render();
      await settle(fixture);
      const c = fixture.componentInstance as any;

      let resolveRevoke!: (value: boolean) => void;
      dialogs.openSimpleDialog.mockImplementationOnce(
        () => new Promise((r) => (resolveRevoke = r)),
      );
      const token: SmAccessToken = {
        id: "tok-a",
        name: "Token A",
        creationDate: "2026-01-01",
        expireAt: null,
      };
      const revokePromise = c.revoke(token);
      parentParamMap$.next(convertToParamMap({ organizationId: ORG_B }));
      paramMap$.next(convertToParamMap({ machineAccountId: "ma-b" }));
      await settle(fixture);
      resolveRevoke(true);
      await revokePromise;
      expect(api.revokeAccessTokens).not.toHaveBeenCalled();

      let resolveDelete!: (value: boolean) => void;
      dialogs.openSimpleDialog.mockImplementationOnce(
        () => new Promise((r) => (resolveDelete = r)),
      );
      const removePromise = c.remove();
      parentParamMap$.next(convertToParamMap({ organizationId: ORG_A }));
      paramMap$.next(convertToParamMap({ machineAccountId: "ma-a" }));
      await settle(fixture);
      resolveDelete(true);
      await removePromise;
      expect(api.deleteMachineAccounts).not.toHaveBeenCalled();
    });

    it("discards late saveGrants and rename responses after org switch", async () => {
      api.getMachineAccount.mockImplementation((_orgId, id) =>
        Promise.resolve(makeAccount(id, id === "ma-a" ? "Bot A" : "Bot B")),
      );
      api.listAccessTokens.mockResolvedValue([]);
      api.getProjectGrants.mockImplementation((_orgId, id) =>
        Promise.resolve(
          id === "ma-b"
            ? [{ projectId: "proj-b", projectName: "Proj B", read: true, write: false, editable: true }]
            : [],
        ),
      );
      api.listProjects.mockResolvedValue([]);

      let resolveGrants!: (value: SmProjectGrant[]) => void;
      api.putProjectGrants.mockImplementationOnce(() => new Promise((r) => (resolveGrants = r)));

      jest.spyOn(SmNameDialogComponent, "open").mockResolvedValueOnce("Bot A Renamed");
      let resolveRename!: (value: SmMachineAccount) => void;
      api.renameMachineAccount.mockImplementationOnce(() => new Promise((r) => (resolveRename = r)));

      const fixture = await render();
      await settle(fixture);
      const c = fixture.componentInstance as any;

      const savePromise = c.saveGrants();
      const renamePromise = c.rename();
      await new Promise((r) => setTimeout(r));
      toast.showToast.mockClear();

      parentParamMap$.next(convertToParamMap({ organizationId: ORG_B }));
      paramMap$.next(convertToParamMap({ machineAccountId: "ma-b" }));
      await settle(fixture);

      resolveGrants([
        { projectId: "proj-a", projectName: "Proj A", read: true, write: true, editable: true },
      ]);
      resolveRename(makeAccount("ma-a", "Bot A Renamed"));
      await Promise.all([savePromise, renamePromise]);

      expect(c.account()?.id).toBe("ma-b");
      expect(c.account()?.name).toBe("Bot B");
      expect(c.grants().map((g: SmProjectGrant) => g.projectId)).toEqual(["proj-b"]);
      expect(toast.showToast).not.toHaveBeenCalled();
    });
  });
});
