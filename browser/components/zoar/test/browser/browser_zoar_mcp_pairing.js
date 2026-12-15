/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

const { ZoarWindow } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/ZoarWindow.sys.mjs"
);
const {
  ZOAR_SETTINGS_URL,
  openZoarFocusSettings,
} = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/ZoarAboutSettings.sys.mjs"
);
const { ZoarMcpGateway } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/mcp/ZoarMcpGateway.sys.mjs"
);
const { showPairingDialog } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/ui/mcp/PairingDialog.sys.mjs"
);
const { HttpServer } = ChromeUtils.importESModule(
  "resource://testing-common/httpd.sys.mjs"
);

let baseUrl;
let docRequests = 0;

add_setup(function () {
  const server = new HttpServer();
  server.registerPrefixHandler("/m502/", (request, response) => {
    docRequests++;
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.write("<!doctype html><title>M5-02 Fixture</title><p>Pending tab</p>");
  });
  server.start(-1);
  // eslint-disable-next-line sdl/no-insecure-url
  baseUrl = `http://localhost:${server.identity.primaryPort}/m502/`;

  registerCleanupFunction(async () => {
    ZoarMcpGateway.disable("test_cleanup");
    await new Promise(resolve => server.stop(resolve));
  });
});

add_task(async function test_default_off_trusted_enable_pairing_dialog_and_zero_wakeups() {
  // 1. Default-off invariant: no listener active on fresh startup
  Assert.equal(ZoarMcpGateway.enabled, false, "MCP bridge is disabled by default");
  Assert.equal(ZoarMcpGateway.getUiState().socketPath, null, "No socket active while disabled");

  const win = await BrowserTestUtils.openNewBrowserWindow();
  registerCleanupFunction(async () => {
    ZoarMcpGateway.disable("cleanup");
    if (!win.closed) {
      await BrowserTestUtils.closeWindow(win);
    }
  });
  win.resizeTo(1180, 760);
  await TestUtils.waitForCondition(
    () =>
      win.gNavToolbox.hasAttribute("data-zoar-tab-strip-hidden") &&
      win.document.getElementById("zoar-atlas-button"),
    "Zoar chrome mounted"
  );

  // Seed a pending tab to prove pairing & IPC status cause ZERO passive wakeups
  const lazyUrl = baseUrl + "pending-tab";
  const lazyTab = win.gBrowser.addWebTab(lazyUrl, {
    createLazyBrowser: true,
    lazyTabTitle: "Pending M5-02 Tab",
  });
  const requestsBefore = docRequests;

  // 2. Open about:zoar-settings#general and verify minimal trusted bridge toggle
  openZoarFocusSettings(win, "#general");
  const browser = await TestUtils.waitForCondition(() => {
    const b = win.gBrowser.selectedBrowser;
    return b?.currentURI?.spec?.startsWith(ZOAR_SETTINGS_URL) ? b : null;
  }, "about:zoar-settings opened");
  await TestUtils.waitForCondition(
    () => browser.contentDocument?.getElementById("zoar-focus-mcp-enabled"),
    "Local MCP bridge toggle rendered in General settings"
  );
  const doc = browser.contentDocument;
  const toggle = doc.getElementById("zoar-focus-mcp-enabled");
  Assert.equal(toggle.checked, false, "Bridge toggle defaults to OFF");

  // 3. Explicit user enable via trusted chrome
  toggle.click();
  await TestUtils.waitForCondition(
    () => ZoarMcpGateway.enabled && ZoarMcpGateway.getUiState().socketPath,
    "Local Unix socket IPC enabled explicitly"
  );
  const enabledState = ZoarMcpGateway.getUiState();
  Assert.equal(enabledState.transport, "unix");
  Assert.ok(await IOUtils.exists(enabledState.socketPath), "Unix socket exists");
  Assert.ok(await IOUtils.exists(enabledState.endpointPath), "endpoint.json exists");

  // 4. Native Pure Focus Pairing Dialog: Cancel / Escape fails closed + restores focus
  const reqCancel = ZoarMcpGateway.pairingService.createPairingRequest({
    clientLabel: "Untrusted Probe Client",
    connectionId: "ui-test-conn-1",
  });
  Assert.equal(reqCancel.ok, true);
  const closeCancelDlg = showPairingDialog(win, reqCancel.pairing, {
    onApprove: () => ZoarMcpGateway.approvePairing(reqCancel.pairing.pairingId),
    onCancel: () => ZoarMcpGateway.denyPairing(reqCancel.pairing.pairingId),
  });
  const dialog = win.document.getElementById("zoar-mcp-pairing-dialog");
  Assert.ok(dialog, "Native trusted-chrome pairing dialog mounted");
  Assert.equal(
    win.document.getElementById("zoar-mcp-pairing-client-value").textContent,
    "Untrusted Probe Client",
    "Claimed client label displayed cleanly"
  );
  Assert.equal(
    win.document.activeElement?.id,
    "zoar-mcp-pairing-cancel",
    "Cancel button receives initial safe focus"
  );
  // Press Escape -> fails closed
  EventUtils.synthesizeKey("KEY_Escape", {}, win);
  const cancelOutcome = await reqCancel.decisionPromise;
  closeCancelDlg();
  Assert.equal(cancelOutcome.ok, false, "Escape cancelled pairing fail-closed");
  Assert.equal(cancelOutcome.code, "USER_DENIED");
  Assert.ok(
    !win.document.getElementById("zoar-mcp-pairing-dialog"),
    "Pairing dialog cleaned up"
  );

  // 5. Native Pure Focus Pairing Dialog: Connect approves single-use grant & updates UI
  const reqApprove = ZoarMcpGateway.pairingService.createPairingRequest({
    clientLabel: "Approved Local MCP Client",
    connectionId: "ui-test-conn-2",
  });
  Assert.equal(reqApprove.ok, true);
  showPairingDialog(win, reqApprove.pairing, {
    onApprove: () => ZoarMcpGateway.approvePairing(reqApprove.pairing.pairingId),
    onCancel: () => ZoarMcpGateway.denyPairing(reqApprove.pairing.pairingId),
  });
  win.document.getElementById("zoar-mcp-pairing-connect").click();
  const approveOutcome = await reqApprove.decisionPromise;
  Assert.equal(approveOutcome.ok, true, "Connect issued ephemeral grant");
  Assert.equal(approveOutcome.credential.length, 64);

  // Verify Focus Settings UI shows connected agent (claimed label, NO credential!)
  await TestUtils.waitForCondition(
    () =>
      !doc.getElementById("zoar-focus-mcp-agents").hidden &&
      doc.getElementById("zoar-focus-mcp-agents").textContent.includes(
        "Approved Local MCP Client"
      ),
    "Connected agent visible in trusted settings"
  );
  Assert.ok(
    !doc.body.textContent.includes(approveOutcome.credential),
    "Raw credential is NEVER rendered in DOM"
  );

  // 6. Revoke all via trusted UI removes grant immediately
  doc.getElementById("zoar-focus-mcp-revoke-all").click();
  await TestUtils.waitForCondition(
    () =>
      ZoarMcpGateway.getUiState().connectedAgents.length === 0 &&
      doc.getElementById("zoar-focus-mcp-agents").hidden,
    "Revoke all cleared connected agent"
  );

  // 7. Private Browsing window cannot enable or pair MCP bridge
  const pbmWin = await BrowserTestUtils.openNewBrowserWindow({ private: true });
  openZoarFocusSettings(pbmWin, "#general");
  const pbmBrowser = await TestUtils.waitForCondition(() => {
    const b = pbmWin.gBrowser.selectedBrowser;
    return b?.currentURI?.spec?.startsWith(ZOAR_SETTINGS_URL) ? b : null;
  });
  await TestUtils.waitForCondition(
    () => pbmBrowser.contentDocument?.getElementById("zoar-focus-mcp-enabled")
  );
  Assert.equal(
    pbmBrowser.contentDocument.getElementById("zoar-focus-mcp-enabled").disabled,
    true,
    "MCP bridge toggle disabled in Private Browsing window"
  );
  await BrowserTestUtils.closeWindow(pbmWin);

  // 8. Disable bridge deletes socket & endpoint cleanly
  toggle.click();
  await TestUtils.waitForCondition(() => !ZoarMcpGateway.enabled);
  Assert.equal(await IOUtils.exists(enabledState.socketPath), false, "Socket cleaned up");
  Assert.equal(await IOUtils.exists(enabledState.endpointPath), false, "Endpoint cleaned up");

  // Zero passive wakeups on pending tab!
  Assert.equal(lazyTab.linkedPanel, null, "Pending tab remained unloaded");
  Assert.equal(docRequests, requestsBefore, "Zero extra fixture document requests");
  Assert.ok(ZoarWindow.getCommands(win), "Existing Zoar window commands unaffected");

  await BrowserTestUtils.closeWindow(win);
});
