/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

const { SessionStore } = ChromeUtils.importESModule(
  "resource:///modules/sessionstore/SessionStore.sys.mjs"
);
const { ZoarWindow } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/ZoarWindow.sys.mjs"
);
const { ZoarMcpGateway } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/mcp/ZoarMcpGateway.sys.mjs"
);

add_task(async function test_zoar_brand_strings_and_chrome_identity_box() {
  const brandBundle = Services.strings.createBundle(
    "chrome://branding/locale/brand.properties"
  );
  Assert.equal(
    brandBundle.GetStringFromName("brandShortName"),
    "Zoar",
    "brandShortName uses Zoar identity"
  );
  Assert.equal(
    brandBundle.GetStringFromName("brandFullName"),
    "Zoar Browser",
    "brandFullName uses Zoar Browser identity"
  );

  const tab = await BrowserTestUtils.openNewForegroundTab(
    gBrowser,
    "about:zoar-settings"
  );
  try {
    const readIdentityLabel = () => {
      const el = document.getElementById("identity-icon-label");
      return (el?.value || el?.textContent || "").trim();
    };
    await TestUtils.waitForCondition(
      () => readIdentityLabel() === "Zoar",
      "Internal Zoar Settings identity pill displays Zoar, never Nightly"
    );
    const label = readIdentityLabel();
    Assert.equal(label, "Zoar");
    Assert.ok(!/nightly|firefox/i.test(label), "No Nightly/Firefox brand leakage");
  } finally {
    BrowserTestUtils.removeTab(tab);
  }
});

add_task(async function test_private_browsing_zoar_visual_identity_and_isolation() {
  const priv = await BrowserTestUtils.openNewBrowserWindow({ private: true });
  registerCleanupFunction(async () => {
    if (!priv.closed) {
      await BrowserTestUtils.closeWindow(priv);
    }
  });
  await TestUtils.waitForCondition(() => ZoarWindow.getPhase(priv) === "ready");

  const doc = priv.document;
  const toolbox = doc.getElementById("navigator-toolbox");
  const navBar = doc.getElementById("nav-bar");
  const surface = doc.getElementById("zoar-flex-island-surface");

  Assert.ok(
    toolbox.hasAttribute("data-zoar-private-chrome"),
    "Private window displays Zoar Private Chrome"
  );
  Assert.ok(
    !toolbox.hasAttribute("data-zoar-chrome"),
    "Private window never mounts workspace chrome marker"
  );
  Assert.ok(surface, "Private window displays Black Flex Island surface");
  Assert.equal(
    priv.getComputedStyle(navBar).getPropertyValue("--zoar-chrome-stylesheet").trim(),
    "mounted",
    "Private window applies Zoar chrome stylesheet"
  );
  Assert.equal(
    priv
      .getComputedStyle(doc.getElementById("urlbar"))
      .getPropertyValue("--zoar-flex-island-stylesheet")
      .trim(),
    "mounted",
    "Private window applies Zoar Flex Island stylesheet"
  );

  // Strict PB data, workspace, and MCP isolation checks
  Assert.equal(ZoarWindow.getTabRegistry(priv), null, "No TabRegistry in PB");
  Assert.equal(
    ZoarWindow.getWorkspaceRepository(priv),
    null,
    "No WorkspaceRepository in PB"
  );
  Assert.equal(ZoarWindow.getCommands(priv), null, "No ZoarCommands in PB");
  Assert.ok(!doc.getElementById("zoar-atlas-button"), "No Tab Atlas button in PB");
  Assert.equal(
    SessionStore.getCustomTabValue(priv.gBrowser.selectedTab, "zoar.tab.v1"),
    "",
    "No Zoar tab metadata written in PB"
  );
  Assert.equal(
    SessionStore.getCustomWindowValue(priv, "zoar.window.v1"),
    "",
    "No Zoar window metadata written in PB"
  );

  const enableResult = await ZoarMcpGateway.enable({ window: priv });
  Assert.equal(enableResult.ok, false, "MCP bridge remains blocked in PB");
  Assert.equal(enableResult.code, "PERMISSION_DENIED");
  Assert.equal(enableResult.reason, "private_browsing");

  // Verify about:privatebrowsing shows Zoar copy and never Nightly/Firefox
  const pbTab = await BrowserTestUtils.openNewForegroundTab(
    priv.gBrowser,
    "about:privatebrowsing"
  );
  try {
    const infoBody = await SpecialPowers.spawn(pbTab.linkedBrowser, [], async () => {
      const el = content.document.getElementById("info-body");
      return el ? el.textContent.trim() : "";
    });
    Assert.ok(
      infoBody.includes("Zoar"),
      `about:privatebrowsing mentions Zoar: ${infoBody}`
    );
    Assert.ok(
      !/nightly|firefox/i.test(infoBody),
      `about:privatebrowsing has no Nightly/Firefox text: ${infoBody}`
    );
  } finally {
    BrowserTestUtils.removeTab(pbTab);
  }

  // Forced-colors / high-contrast suspends Zoar Private Chrome cleanly
  await SpecialPowers.pushPrefEnv({ set: [["ui.useAccessibilityTheme", 1]] });
  try {
    await TestUtils.waitForCondition(
      () =>
        priv.matchMedia("(prefers-contrast)").matches &&
        !toolbox.hasAttribute("data-zoar-private-chrome"),
      "High-contrast mode cleanly suspends Zoar Private Chrome"
    );
  } finally {
    await SpecialPowers.popPrefEnv();
  }
  await TestUtils.waitForCondition(
    () => toolbox.hasAttribute("data-zoar-private-chrome"),
    "Zoar Private Chrome restores cleanly when high-contrast ends"
  );
  await TestUtils.waitForCondition(
    () => window.gNavToolbox.hasAttribute("data-zoar-chrome"),
    "Main harness window restored Zoar chrome after high-contrast check"
  );

  await BrowserTestUtils.closeWindow(priv);
  await SimpleTest.promiseFocus(window);
});

add_task(async function test_account_promo_does_not_hide_native_account_status() {
  // Mount a copy of the real App Menu view so CSS can be exercised without
  // opening the menu, loading promotion services, or changing account state.
  const source = PanelUI.mainView;
  const view = document.createXULElement("panelview");
  view.id = source.id;
  const status = document.importNode(
    source.querySelector("#appMenu-fxa-status2"),
    false
  );
  view.append(status);
  const root = document.documentElement;
  const disabled = root.getAttribute("fxadisabled");
  try {
    root.removeAttribute("fxadisabled");
    root.append(view);
    status.removeAttribute("fxastatus");
    Assert.equal(
      getComputedStyle(status).display,
      "none",
      "The unconfigured account promotion stays out of the App Menu"
    );
    for (const state of ["login-failed", "unverified", "signedin"]) {
      status.setAttribute("fxastatus", state);
      Assert.notEqual(
        getComputedStyle(status).display,
        "none",
        `The native account row remains visible in the ${state} state`
      );
    }
  } finally {
    view.remove();
    if (disabled !== null) {
      root.setAttribute("fxadisabled", disabled);
    }
  }
});

add_task(async function test_classic_tab_strip_retains_zoar_flex_island_and_icons() {
  await SpecialPowers.pushPrefEnv({
    set: [["zoar.ui.zeroTab.enabled", false]],
  });
  let win;
  try {
    win = await BrowserTestUtils.openNewBrowserWindow();
    await TestUtils.waitForCondition(() => ZoarWindow.getPhase(win) === "ready");
    const doc = win.document;
    const toolbox = doc.getElementById("navigator-toolbox");
    Assert.ok(
      toolbox.hasAttribute("data-zoar-chrome"),
      "Classic tab strip mode retains Zoar chrome marker"
    );
    Assert.ok(
      !toolbox.hasAttribute("data-zoar-tab-strip-hidden"),
      "Classic tab strip is visible when zeroTab=false"
    );
    Assert.ok(
      doc.getElementById("zoar-flex-island-surface"),
      "Classic tab strip mode retains Black Flex Island surface"
    );
    const fxView = doc.getElementById("firefox-view-button");
    if (fxView) {
      Assert.equal(
        win.getComputedStyle(fxView).display,
        "none",
        "Firefox View button hidden in Zoar classic tab strip mode"
      );
    }
    const backIcon = win.getComputedStyle(doc.getElementById("back-button")).listStyleImage;
    Assert.ok(
      backIcon.includes("zoar/icons/back.svg"),
      `Classic tab strip mode uses Lucide toolbar icons: ${backIcon}`
    );
  } finally {
    if (win && !win.closed) {
      await BrowserTestUtils.closeWindow(win);
    }
    await SpecialPowers.popPrefEnv();
    await TestUtils.waitForCondition(
      () => window.gNavToolbox.hasAttribute("data-zoar-tab-strip-hidden"),
      "Main harness window restored Zero Tab state cleanly"
    );
    await SimpleTest.promiseFocus(window);
  }
});
