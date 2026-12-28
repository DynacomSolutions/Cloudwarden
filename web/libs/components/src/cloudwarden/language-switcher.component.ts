import { CommonModule } from "@angular/common";
import { ChangeDetectionStrategy, Component, inject, input } from "@angular/core";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";

export type CwLocaleOption = {
  locale: "en-GB" | "th";
  label: string;
};

/**
 * Lightweight, accessible language switcher for Cloudwarden (`en-GB` / `th`).
 * Persists the selection through `I18nService.setLocale(...)` and reloads so all
 * translated bundles and `<html lang="...">` styles apply cleanly.
 */
@Component({
  selector: "cw-language-switcher",
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div
      class="tw-inline-flex tw-items-center tw-gap-1 tw-rounded-lg tw-border tw-border-solid tw-border-secondary-300 tw-bg-background-alt tw-p-0.5"
      role="group"
      [attr.aria-label]="ariaLabel"
      data-testid="cw-language-switcher"
      [class.tw-w-full]="fullWidth()"
      [class.tw-justify-between]="fullWidth()"
    >
      @for (option of options; track option.locale) {
        <button
          type="button"
          class="tw-rounded-md tw-px-2 tw-py-1 tw-text-xs tw-font-semibold tw-leading-normal tw-transition-colors focus-visible:tw-outline focus-visible:tw-outline-2 focus-visible:tw-outline-offset-1 focus-visible:tw-outline-primary-600"
          [class.tw-bg-primary-600]="isActive(option.locale)"
          [class.tw-text-contrast]="isActive(option.locale)"
          [class.tw-text-main]="!isActive(option.locale)"
          [class.hover:tw-bg-hover-default]="!isActive(option.locale)"
          [class.tw-flex-1]="fullWidth()"
          [attr.aria-pressed]="isActive(option.locale)"
          [attr.lang]="option.locale"
          [attr.data-locale]="option.locale"
          (click)="selectLocale(option.locale)"
        >
          {{ option.label }}
        </button>
      }
    </div>
  `,
})
export class CwLanguageSwitcherComponent {
  readonly fullWidth = input(false);

  private readonly i18nService = inject(I18nService);

  protected readonly options: readonly CwLocaleOption[] = [
    { locale: "en-GB", label: "EN (UK)" },
    { locale: "th", label: "ไทย" },
  ];

  protected get ariaLabel(): string {
    return this.isActive("th") ? "เลือกภาษา" : "Select language";
  }

  protected isActive(locale: "en-GB" | "th"): boolean {
    const current = (this.i18nService.translationLocale ?? "en-GB").toLowerCase();
    if (locale === "th") {
      return current === "th" || current.startsWith("th-");
    }
    return current === "en-gb" || current === "en" || current.startsWith("en-");
  }

  protected async selectLocale(locale: "en-GB" | "th"): Promise<void> {
    if (this.i18nService.translationLocale === locale) {
      return;
    }
    await this.i18nService.setLocale(locale);
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale;
    }
    if (typeof window !== "undefined") {
      window.location.reload();
    }
  }
}
