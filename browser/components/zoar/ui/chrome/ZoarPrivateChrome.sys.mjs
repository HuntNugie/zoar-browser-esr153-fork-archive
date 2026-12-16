/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

import { openZoarFocusSettings } from "moz-src:///browser/components/zoar/ZoarAboutSettings.sys.mjs";
import {
  observeZoarPreferences,
  resolveNavigationState,
} from "moz-src:///browser/components/zoar/ZoarPreferences.sys.mjs";
import {
  SUPPORTED_THEME_IDS,
  THEME_PREF,
  ZOAR_THEME_IDS,
} from "moz-src:///browser/components/zoar/ZoarTheme.sys.mjs";

export const PRIVATE_CHROME_MARKER = "data-zoar-private-chrome";

const FLUENT_RESOURCE = "browser/zoar.ftl";
const PRIVATE_STYLESHEETS = [
  "chrome://browser/content/zoar/tokens.css",
  "chrome://browser/content/zoar/icons.css",
  "chrome://browser/content/zoar/chrome.css",
  "chrome://browser/content/zoar/flex-island.css",
];

const SUSPEND_ATTRIBUTES = [
  "customizing",
  "inFullscreen",
  "inDOMFullscreen",
  "taskbartab",
  "theme-image-in-toolbox",
];

/**
 * Presentation-only Zoar chrome controller for Private Browsing windows.
 *
 * Strictly decoupled from WorkspaceRepository, TabRegistry, ZoarCommands,
 * Tab Atlas, Dynamic Dock, Radial Tab Switcher, Command Center, SessionStore,
 * and MCP Bridge — zero browsing data, tab metadata, or workspace state is
 * ever read or persisted here.
 */
export class ZoarPrivateChromeController {
  #window;
  #root;
  #toolbox;
  #navBar;
  #islandSurface = null;
  #islandLifetime = null;
  #menuSettings = null;
  #localized = false;
  #earlyChrome;
  #signal;
  #accessibilityColors;
  #running = false;
  #customizing = false;
  #mounted = false;
  #sheets = [];
  #cleanup = [];

  constructor(window, signal, earlyChrome = null) {
    this.#window = window;
    this.#signal = signal;
    this.#earlyChrome = earlyChrome;
  }

  #releaseEarlyChrome() {
    if (this.#earlyChrome) {
      const early = this.#earlyChrome;
      this.#earlyChrome = null;
      early.rollback();
    }
  }

  start() {
    const win = this.#window;
    if (
      this.#running ||
      this.#signal.aborted ||
      win.closed ||
      !win.toolbar?.visible ||
      !win.gBrowserInit?.delayedStartupFinished
    ) {
      this.#releaseEarlyChrome();
      return;
    }

    const doc = win.document;
    this.#root = doc.documentElement;
    this.#toolbox = doc.getElementById("navigator-toolbox");
    this.#navBar = doc.getElementById("nav-bar");
    if (
      doc.documentURI !== "chrome://browser/content/browser.xhtml" ||
      this.#root.hasAttribute("taskbartab") ||
      this.#toolbox?.hasAttribute("data-zoar-chrome") ||
      (this.#toolbox?.hasAttribute(PRIVATE_CHROME_MARKER) &&
        !this.#earlyChrome?.ownsMarker) ||
      this.#navBar?.parentElement !== this.#toolbox ||
      !doc.getElementById("TabsToolbar") ||
      !win.gURLBar ||
      win.gURLBar !== doc.getElementById("urlbar")
    ) {
      this.#releaseEarlyChrome();
      return;
    }

    this.#running = true;
    try {
      this.#listen(this.#signal, "abort", this.#stop);
      this.#listen(this.#toolbox, "beforecustomization", () => {
        this.#customizing = true;
        this.#update();
      });
      this.#listen(this.#toolbox, "aftercustomization", () => {
        this.#customizing = false;
        this.#update();
      });
      this.#listen(win, "fullscreen", this.#update);
      this.#listen(win, "MozPointerLockExited", this.#update);
      Services.obs.addObserver(this.#update, "pointer-lock-entered");
      this.#cleanup.push(() =>
        Services.obs.removeObserver(this.#update, "pointer-lock-entered")
      );
      this.#accessibilityColors = win.matchMedia(
        "(forced-colors: active), (prefers-contrast)"
      );
      this.#listen(this.#accessibilityColors, "change", this.#update);

      const observer = new win.MutationObserver(this.#update);
      observer.observe(this.#root, { attributeFilter: SUSPEND_ATTRIBUTES });
      this.#cleanup.push(() => observer.disconnect());

      Services.prefs.addObserver(THEME_PREF, this.#update);
      this.#cleanup.push(() =>
        Services.prefs.removeObserver(THEME_PREF, this.#update)
      );
      this.#cleanup.push(observeZoarPreferences(this.#update));
      this.#update();
    } catch (error) {
      this.#stop();
      console.warn("Zoar private chrome could not initialize", error);
    }
  }

  #listen(target, type, listener) {
    target.addEventListener(type, listener);
    this.#cleanup.push(() => target.removeEventListener(type, listener));
  }

  #loadSheet(uri) {
    if (this.#earlyChrome?.claimSheet(uri)) {
      return;
    }
    this.#window.windowUtils.loadSheetUsingURIString(
      uri,
      Ci.nsIDOMWindowUtils.AUTHOR_SHEET
    );
  }

  #removeSheets() {
    for (const uri of this.#sheets.splice(0).reverse()) {
      try {
        this.#window.windowUtils.removeSheetUsingURIString(
          uri,
          Ci.nsIDOMWindowUtils.AUTHOR_SHEET
        );
      } catch {
        // Ignore if document is tearing down.
      }
    }
  }

  #update = () => {
    if (!this.#running || this.#signal.aborted || this.#window.closed) {
      return;
    }
    try {
      const nav = resolveNavigationState();
      const themeId = Services.prefs.getStringPref(
        THEME_PREF,
        ZOAR_THEME_IDS.system
      );
      const canPresent =
        !this.#customizing &&
        !this.#window.fullScreen &&
        !this.#window.PointerLock?.isActive &&
        !this.#accessibilityColors.matches &&
        !SUSPEND_ATTRIBUTES.some(attr => this.#root.hasAttribute(attr)) &&
        SUPPORTED_THEME_IDS.has(themeId) &&
        nav.effective.flexIsland;

      if (!canPresent) {
        this.#unmount();
        this.#releaseEarlyChrome();
        return;
      }

      if (!this.#mounted) {
        this.#mount();
      }
      this.#releaseEarlyChrome();
    } catch (error) {
      this.#stop();
      console.warn("Zoar private chrome fell back safely", error);
    }
  };

  #mount() {
    const win = this.#window;
    const doc = win.document;

    for (const uri of PRIVATE_STYLESHEETS) {
      this.#sheets.push(uri);
      this.#loadSheet(uri);
    }
    this.#earlyChrome?.claimMarker();
    this.#toolbox.setAttribute(PRIVATE_CHROME_MARKER, "");
    this.#mounted = true;

    const adoptedSurface = this.#earlyChrome?.claimIslandSurface();
    if (
      adoptedSurface?.isConnected &&
      adoptedSurface.parentNode === this.#navBar
    ) {
      this.#islandSurface = adoptedSurface;
    } else {
      adoptedSurface?.remove();
      this.#islandSurface = doc.createXULElement("box");
      this.#islandSurface.id = "zoar-flex-island-surface";
      this.#islandSurface.setAttribute("aria-hidden", "true");
      this.#islandSurface.setAttribute("skipintoolbarset", "true");
      this.#navBar.append(this.#islandSurface);
    }

    const urlbar = win.gURLBar;
    const { inputField } = urlbar;
    this.#islandLifetime = new win.AbortController();
    const { signal } = this.#islandLifetime;
    const enterSearch = () => this.#navBar.setAttribute("data-zoar-search", "");
    const exitSearch = () => this.#navBar.removeAttribute("data-zoar-search");
    inputField.addEventListener("input", enterSearch, { signal });
    inputField.addEventListener(
      "pointerdown",
      event => {
        if (event.button === 0) {
          enterSearch();
        }
      },
      { signal }
    );
    inputField.addEventListener("blur", exitSearch, { signal });
    doc.addEventListener(
      "command",
      event => {
        if (event.target.id === "Browser:OpenLocation") {
          enterSearch();
        }
      },
      { signal, capture: true }
    );
    urlbar.addEventListener("SetURI", exitSearch, { signal });
    let resultsWereOpen = urlbar.hasAttribute("open");
    const resultsObserver = new win.MutationObserver(() => {
      const resultsOpen = urlbar.hasAttribute("open");
      if (resultsWereOpen && !resultsOpen) {
        exitSearch();
      }
      resultsWereOpen = resultsOpen;
    });
    resultsObserver.observe(urlbar, { attributeFilter: ["open"] });
    signal.addEventListener("abort", () => resultsObserver.disconnect(), {
      once: true,
    });
    urlbar.addEventListener(
      "keydown",
      event => {
        if (event.key === "Escape" && !event.isComposing) {
          win.queueMicrotask(() => {
            if (!signal.aborted && !urlbar.view.isOpen) {
              exitSearch();
            }
          });
        }
      },
      { signal, capture: true }
    );

    // Add read-only Zoar Settings shortcut in AppMenu if not already present.
    const appMenu = win.PanelUI?.mainView;
    const settingsBtn = appMenu?.querySelector("#appMenu-settings-button");
    if (
      settingsBtn &&
      !doc.getElementById("zoar-open-settings") &&
      win.openTrustedLinkIn
    ) {
      doc.l10n.addResourceIds([FLUENT_RESOURCE]);
      this.#localized = true;
      const item = doc.createXULElement("toolbarbutton");
      item.id = "zoar-open-settings";
      item.className = "subviewbutton subviewbutton-iconic";
      item.addEventListener(
        "command",
        () => {
          win.PanelUI?.hide?.();
          openZoarFocusSettings(win);
        },
        { signal }
      );
      doc.l10n.setAttributes(item, "zoar-open-settings");
      settingsBtn.before(item);
      this.#menuSettings = item;
    }
  }

  #unmount() {
    this.#islandLifetime?.abort();
    this.#islandLifetime = null;
    this.#navBar?.removeAttribute("data-zoar-search");
    this.#islandSurface?.remove();
    this.#islandSurface = null;
    this.#menuSettings?.remove();
    this.#menuSettings = null;
    if (this.#localized) {
      this.#localized = false;
      try {
        this.#window.document.l10n?.removeResourceIds([FLUENT_RESOURCE]);
      } catch {
        // Ignore teardown errors.
      }
    }
    if (this.#mounted) {
      this.#toolbox?.removeAttribute(PRIVATE_CHROME_MARKER);
      this.#mounted = false;
    }
    this.#removeSheets();
  }

  #stop = () => {
    this.#running = false;
    this.#unmount();
    this.#releaseEarlyChrome();
    for (const dispose of this.#cleanup.splice(0).reverse()) {
      try {
        dispose();
      } catch {
        // Ignore teardown errors.
      }
    }
  };
}
