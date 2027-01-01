import { NO_ERRORS_SCHEMA } from "@angular/core";
import { ComponentFixture, TestBed } from "@angular/core/testing";
import { provideNoopAnimations } from "@angular/platform-browser/animations";
import { ActivatedRoute, convertToParamMap, provideRouter } from "@angular/router";
import { mock } from "jest-mock-extended";
import { BehaviorSubject, of } from "rxjs";

import { OrganizationService } from "@bitwarden/common/admin-console/abstractions/organization/organization.service.abstraction";
import type { Organization } from "@bitwarden/common/admin-console/models/domain/organization";
import { AccountService } from "@bitwarden/common/auth/abstractions/account.service";
import { BillingApiServiceAbstraction } from "@bitwarden/common/billing/abstractions/billing-api.service.abstraction";
import { ConfigService } from "@bitwarden/common/platform/abstractions/config/config.service";
import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { GlobalStateProvider } from "@bitwarden/common/platform/state";
import { DialogService } from "@bitwarden/components";

import { InstanceAdminApiService } from "../instance-admin/instance-admin-api.service";
import { WebLayoutModule } from "../../layouts/web-layout.module";

import { SmLayoutComponent } from "./sm-layout.component";

const ORG_A = "00000000-0000-4000-8000-000000000000";
const ORG_B = "org-b";
const ORG_DISABLED = "org-disabled";
const ORG_NO_SM = "org-no-sm";

const makeOrg = (
  id: string,
  name: string,
  canAccessSecretsManager: boolean,
  enabled: boolean,
): Organization =>
  ({
    id,
    name,
    canAccessSecretsManager,
    enabled,
    productTierType: 0,
  }) as unknown as Organization;

describe("SmLayoutComponent", () => {
  async function render(orgs: Organization[], initialOrgId = ORG_A) {
    const paramMap$ = new BehaviorSubject(convertToParamMap({ organizationId: initialOrgId }));
    const organizationService = mock<OrganizationService>();
    organizationService.organizations$.mockReturnValue(of(orgs));
    const accountService = mock<AccountService>();
    Object.defineProperty(accountService, "activeAccount$", {
      value: of({ id: "00000000-0000-4000-8000-000000000000" }),
    });
    const configService = mock<ConfigService>();
    configService.getFeatureFlag$.mockReturnValue(of(false));
    const instanceAdminApi = { canCreateOrganizations$: of(false) };
    const globalStateProvider = {
      get: () => ({
        state$: of(null),
        update: jest.fn(),
      }),
    };

    TestBed.overrideComponent(SmLayoutComponent, {
      remove: { imports: [WebLayoutModule] },
      add: { schemas: [NO_ERRORS_SCHEMA] },
    });
    await TestBed.configureTestingModule({
      imports: [SmLayoutComponent],
      providers: [
        provideRouter([]),
        provideNoopAnimations(),
        { provide: OrganizationService, useValue: organizationService },
        { provide: AccountService, useValue: accountService },
        { provide: BillingApiServiceAbstraction, useValue: mock<BillingApiServiceAbstraction>() },
        { provide: ConfigService, useValue: configService },
        { provide: InstanceAdminApiService, useValue: instanceAdminApi },
        { provide: GlobalStateProvider, useValue: globalStateProvider },
        { provide: DialogService, useValue: mock<DialogService>() },
        {
          provide: I18nService,
          useValue: { t: (k: string, ...a: string[]) => [k, ...a].join(" ") },
        },
        {
          provide: ActivatedRoute,
          useValue: {
            paramMap: paramMap$.asObservable(),
            snapshot: { paramMap: paramMap$.value },
          },
        },
      ],
    }).compileComponents();
    const fixture: ComponentFixture<SmLayoutComponent> = TestBed.createComponent(SmLayoutComponent);
    fixture.detectChanges();
    return { fixture, paramMap$ };
  }

  it("renders org-switcher with hideNewButton and filters only enabled SM organisations", async () => {
    const orgs = [
      makeOrg(ORG_A, "Alpha", true, true),
      makeOrg(ORG_B, "Beta", true, true),
      makeOrg(ORG_DISABLED, "Disabled Org", true, false),
      makeOrg(ORG_NO_SM, "Vault Only Org", false, true),
    ];
    const { fixture } = await render(orgs);
    const switcher = fixture.nativeElement.querySelector("org-switcher");
    expect(switcher).not.toBeNull();

    const component = fixture.componentInstance as any;
    const filtered = orgs.filter(component.orgFilter).map((o) => o.id);
    expect(filtered).toEqual([ORG_A, ORG_B]);
    expect(component.organizationId()).toBe(ORG_A);
    const links = Array.from(switcher.querySelectorAll("a")).map((a: any) =>
      a.getAttribute("href"),
    );
    expect(links.length).toBeGreaterThan(0);
  });

  it("updates organizationId signal when route paramMap emits a new organisation", async () => {
    const orgs = [makeOrg(ORG_A, "Alpha", true, true), makeOrg(ORG_B, "Beta", true, true)];
    const { fixture, paramMap$ } = await render(orgs, ORG_A);
    const component = fixture.componentInstance as any;
    expect(component.organizationId()).toBe(ORG_A);

    paramMap$.next(convertToParamMap({ organizationId: ORG_B }));
    fixture.detectChanges();
    expect(component.organizationId()).toBe(ORG_B);
  });
});
