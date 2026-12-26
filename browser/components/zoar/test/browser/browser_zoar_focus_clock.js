/* Any copyright is dedicated to the Public Domain.
 * http://creativecommons.org/publicdomain/zero/1.0/ */

"use strict";

const { ZoarProfile } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/ZoarStartup.sys.mjs"
);
const { ZoarWindow } = ChromeUtils.importESModule(
  "moz-src:///browser/components/zoar/ZoarWindow.sys.mjs"
);

async function waitForClockButton(win) {
  await TestUtils.waitForCondition(
    () =>
      ZoarWindow.getPhase(win) === "ready" &&
      Boolean(win.document.getElementById("zoar-clock-button")),
    "Zoar Focus Clock button mounted in Flex Island"
  );
  return win.document.getElementById("zoar-clock-button");
}

function resetClockState() {
  const svc = ZoarProfile.focusClock;
  if (!svc) {
    return;
  }
  svc.cancelTimer();
  svc.stopPomodoro();
  svc.dismissMissedAlarms();
  for (const a of svc.getSnapshot().alarms) {
    svc.deleteAlarm(a.id);
  }
  svc.setUse24Hour(true);
}

registerCleanupFunction(() => {
  resetClockState();
});

add_task(async function test_focus_clock_flex_island_centering_lazy_popup_and_modes() {
  resetClockState();
  const win = await BrowserTestUtils.openNewBrowserWindow();
  registerCleanupFunction(async () => {
    if (!win.closed) {
      await BrowserTestUtils.closeWindow(win);
    }
  });
  win.resizeTo(1280, 760);
  const clockBtn = await waitForClockButton(win);
  await TestUtils.waitForCondition(() => win.innerWidth >= 1100);
  await new Promise(r => win.requestAnimationFrame(() => win.requestAnimationFrame(r)));

  // 1. Lazy popup initialization: zero popup DOM before first click
  Assert.equal(
    win.document.getElementById("zoar-clock-popup"),
    null,
    "Popup DOM is lazily initialized only when opened"
  );
  Assert.equal(clockBtn.getAttribute("aria-expanded"), "false");

  const timeText = win.document.getElementById("zoar-clock-time").textContent;
  Assert.ok(/^\d{2}:\d{2}$/.test(timeText), `Compact local time displayed: ${timeText}`);

  // 2. Flex Island stays centered horizontally (delta <= 2px) with clock mounted
  const navRect = win.document.getElementById("nav-bar").getBoundingClientRect();
  const islandRect = win.document
    .getElementById("zoar-flex-island-surface")
    .getBoundingClientRect();
  const clockRect = clockBtn.getBoundingClientRect();
  Assert.lessOrEqual(
    clockRect.right,
    islandRect.right + 1,
    "Clock pill stays strictly inside Flex Island black capsule"
  );
  const idleDelta = Math.abs(
    islandRect.left + islandRect.width / 2 - (navRect.left + navRect.width / 2)
  );
  Assert.lessOrEqual(
    idleDelta,
    2,
    `Flex Island remains horizontally centered with idle clock (delta=${idleDelta.toFixed(1)}px)`
  );
  const atlasIcon = win.document
    .getElementById("zoar-atlas-button")
    .querySelector(".toolbarbutton-icon");
  const atlasCenterY =
    (atlasIcon.getBoundingClientRect().top + atlasIcon.getBoundingClientRect().bottom) / 2;
  const clockCenterY = (clockRect.top + clockRect.bottom) / 2;
  const clockTextRect = win.document
    .getElementById("zoar-clock-time")
    .getBoundingClientRect();
  const clockTextCenterY = (clockTextRect.top + clockTextRect.bottom) / 2;
  const islandCenterY = (islandRect.top + islandRect.bottom) / 2;
  Assert.lessOrEqual(
    Math.abs(clockCenterY - islandCenterY),
    1,
    `Idle clock button vertically centered in Flex Island (clock=${clockCenterY.toFixed(2)}, island=${islandCenterY.toFixed(2)})`
  );
  Assert.lessOrEqual(
    Math.abs(clockTextCenterY - atlasCenterY),
    1,
    `Idle clock text vertically aligned with Tab Atlas icon (text=${clockTextCenterY.toFixed(2)}, atlas=${atlasCenterY.toFixed(2)})`
  );

  // 3. Click clock -> opens anchored popup with 3 modes (Alarm, Timer, Pomodoro)
  await SimpleTest.promiseFocus(win);
  EventUtils.synthesizeMouseAtCenter(clockBtn, {}, win);
  await TestUtils.waitForCondition(
    () => Boolean(win.document.getElementById("zoar-clock-popup")),
    "Anchored Focus Clock popup opens"
  );
  Assert.equal(clockBtn.getAttribute("aria-expanded"), "true");

  const tabAlarm = win.document.getElementById("zoar-clock-tab-alarm");
  const tabTimer = win.document.getElementById("zoar-clock-tab-timer");
  const tabPomo = win.document.getElementById("zoar-clock-tab-pomodoro");
  Assert.ok(tabAlarm && tabTimer && tabPomo, "All three modes present");

  // Keyboard arrow navigation between mode tabs
  tabTimer.focus();
  EventUtils.synthesizeKey("KEY_ArrowRight", {}, win);
  Assert.equal(
    tabPomo.getAttribute("aria-selected"),
    "true",
    "ArrowRight switches from Timer to Pomodoro tab"
  );
  EventUtils.synthesizeKey("KEY_ArrowRight", {}, win);
  Assert.equal(
    tabAlarm.getAttribute("aria-selected"),
    "true",
    "ArrowRight wraps to Alarm tab"
  );

  // 4. Alarm UI: create, toggle, delete
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-alarm-add"),
    {},
    win
  );
  const labelInput = win.document.getElementById("zoar-clock-alarm-label");
  labelInput.value = "Daily Standup";
  win.document.getElementById("zoar-clock-alarm-hour").value = "9";
  win.document.getElementById("zoar-clock-alarm-minute").value = "30";
  win.document.getElementById("zoar-clock-alarm-schedule").value = "weekdays";
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-alarm-save"),
    {},
    win
  );
  await TestUtils.waitForCondition(
    () => win.document.querySelectorAll(".zoar-clock-alarm-item").length === 1,
    "New alarm rendered in list"
  );
  Assert.ok(
    win.document.querySelector(".zoar-clock-alarm-meta").textContent.includes("Daily Standup"),
    "Alarm label rendered"
  );

  // Toggle alarm off then delete
  const sw = win.document.querySelector(".zoar-clock-switch");
  EventUtils.synthesizeMouseAtCenter(sw, {}, win);
  await TestUtils.waitForCondition(
    () => ZoarProfile.focusClock.getSnapshot().alarms[0].enabled === false
  );
  const delBtn = win.document.querySelector(".zoar-clock-mini-danger");
  EventUtils.synthesizeMouseAtCenter(delBtn, {}, win);
  await TestUtils.waitForCondition(
    () => ZoarProfile.focusClock.getSnapshot().alarms.length === 0
  );

  // 5. Timer UI: start -> close popup -> countdown continues in Flex Island across tab switch!
  EventUtils.synthesizeMouseAtCenter(tabTimer, {}, win);
  EventUtils.synthesizeMouseAtCenter(
    win.document.querySelector('[data-preset-min="5"]'),
    {},
    win
  );
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-timer-primary"),
    {},
    win
  );
  await TestUtils.waitForCondition(
    () =>
      !win.document.getElementById("zoar-clock-countdown").hidden &&
      ZoarProfile.focusClock.getSnapshot().timer.status === "running",
    "Compact countdown badge appears beside clock when Timer runs"
  );

  // Escape closes popup and restores focus cleanly to #zoar-clock-button WITHOUT stopping timer
  EventUtils.synthesizeKey("KEY_Escape", {}, win);
  await TestUtils.waitForCondition(
    () => !win.document.getElementById("zoar-clock-popup"),
    "Escape dismisses Focus Clock popup"
  );
  Assert.equal(
    win.document.activeElement,
    clockBtn,
    "Focus restored back to clock trigger on Escape"
  );
  Assert.equal(
    ZoarProfile.focusClock.getSnapshot().timer.status,
    "running",
    "Closing popup does not interrupt running Timer"
  );

  // Verify Flex Island stays horizontally centered even WITH active countdown badge!
  await new Promise(r => win.requestAnimationFrame(() => win.requestAnimationFrame(r)));
  const activeNavRect = win.document.getElementById("nav-bar").getBoundingClientRect();
  const activeIslandRect = win.document
    .getElementById("zoar-flex-island-surface")
    .getBoundingClientRect();
  const activeDelta = Math.abs(
    activeIslandRect.left +
      activeIslandRect.width / 2 -
      (activeNavRect.left + activeNavRect.width / 2)
  );
  Assert.lessOrEqual(
    activeDelta,
    2,
    `Flex Island stays horizontally centered with active countdown (delta=${activeDelta.toFixed(1)}px)`
  );
  const activeClockRect = clockBtn.getBoundingClientRect();
  const activeCountdownRect = win.document
    .getElementById("zoar-clock-countdown")
    .getBoundingClientRect();
  const activeIslandCenterY = (activeIslandRect.top + activeIslandRect.bottom) / 2;
  Assert.lessOrEqual(
    Math.abs((activeClockRect.top + activeClockRect.bottom) / 2 - activeIslandCenterY),
    1,
    "Active clock button stays vertically centered in Flex Island"
  );
  Assert.lessOrEqual(
    Math.abs(
      (activeCountdownRect.top + activeCountdownRect.bottom) / 2 - activeIslandCenterY
    ),
    1,
    "Active countdown pill stays vertically centered in Flex Island"
  );

  // Switching browser tab does not interrupt countdown
  const tab2 = BrowserTestUtils.addTab(win.gBrowser, "about:blank");
  win.gBrowser.selectedTab = tab2;
  Assert.equal(
    ZoarProfile.focusClock.getSnapshot().timer.status,
    "running",
    "Countdown continues across tab switch"
  );
  BrowserTestUtils.removeTab(tab2);

  // 6. Narrow 500px window: zero collision between Clock, Atlas, and PanelUI
  win.resizeTo(500, 700);
  await TestUtils.waitForCondition(() => win.innerWidth <= 560);
  await new Promise(r => win.requestAnimationFrame(() => win.requestAnimationFrame(r)));
  const narrowIsland = win.document
    .getElementById("zoar-flex-island-surface")
    .getBoundingClientRect();
  const narrowClock = clockBtn.getBoundingClientRect();
  const narrowPanel = win.document
    .getElementById("PanelUI-button")
    .getBoundingClientRect();
  Assert.lessOrEqual(
    narrowClock.right,
    narrowIsland.right + 1,
    "Clock stays inside Flex Island at 500px narrow viewport"
  );
  Assert.lessOrEqual(
    narrowClock.right,
    narrowPanel.left + 1,
    "Clock never overlaps PanelUI Settings button at 500px"
  );

  // Restore standard size & cancel timer, test Pomodoro UI
  win.resizeTo(1280, 760);
  await TestUtils.waitForCondition(() => win.innerWidth >= 1100);
  EventUtils.synthesizeMouseAtCenter(clockBtn, {}, win);
  await TestUtils.waitForCondition(() =>
    Boolean(win.document.getElementById("zoar-clock-popup"))
  );
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-timer-cancel"),
    {},
    win
  );
  await TestUtils.waitForCondition(
    () => ZoarProfile.focusClock.getSnapshot().timer.status === "idle"
  );

  // Pomodoro mode: start, skip to short break, stop
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-tab-pomodoro"),
    {},
    win
  );
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-pomo-primary"),
    {},
    win
  );
  await TestUtils.waitForCondition(
    () =>
      ZoarProfile.focusClock.getSnapshot().pomodoro.status === "running" &&
      !win.document.getElementById("zoar-clock-countdown").hidden
  );
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-pomo-skip"),
    {},
    win
  );
  await TestUtils.waitForCondition(
    () => ZoarProfile.focusClock.getSnapshot().pomodoro.phase === "shortBreak"
  );
  EventUtils.synthesizeMouseAtCenter(
    win.document.getElementById("zoar-clock-pomo-stop"),
    {},
    win
  );
  await TestUtils.waitForCondition(
    () => ZoarProfile.focusClock.getSnapshot().pomodoro.status === "idle"
  );

  // 7. Native security/URLbar priority: opening URLbar popover immediately dismisses clock popup
  EventUtils.synthesizeKey("l", { accelKey: true }, win);
  win.gURLBar.setAttribute("open", "true");
  await TestUtils.waitForCondition(
    () => !win.document.getElementById("zoar-clock-popup"),
    "Native URLbar overlay dismisses Focus Clock popup"
  );
  win.gURLBar.removeAttribute("open");
});

add_task(async function test_private_browsing_isolation_and_multiwindow_single_toast() {
  resetClockState();
  const win1 = await BrowserTestUtils.openNewBrowserWindow();
  const win2 = await BrowserTestUtils.openNewBrowserWindow();
  const privWin = await BrowserTestUtils.openNewBrowserWindow({ private: true });
  registerCleanupFunction(async () => {
    for (const w of [privWin, win2, win1]) {
      if (!w.closed) {
        await BrowserTestUtils.closeWindow(w);
      }
    }
    resetClockState();
  });

  await waitForClockButton(win1);
  await waitForClockButton(win2);
  const privClockBtn = await waitForClockButton(privWin);

  // Seed normal-profile alarm & running Pomodoro
  ZoarProfile.focusClock.createAlarm({
    label: "Normal Profile Secret Alarm",
    hour: 18,
    minute: 0,
    schedule: "daily",
  });
  ZoarProfile.focusClock.startPomodoro();

  await TestUtils.waitForCondition(
    () =>
      !win1.document.getElementById("zoar-clock-countdown").hidden &&
      !win2.document.getElementById("zoar-clock-countdown").hidden,
    "Both normal windows reflect active normal-profile Pomodoro countdown"
  );

  // Private window MUST NOT show normal-profile countdown or alarms!
  Assert.equal(
    privWin.document.getElementById("zoar-clock-countdown").hidden,
    true,
    "Private Browsing window does NOT expose normal-profile countdown"
  );
  privWin.resizeTo(1280, 760);
  await TestUtils.waitForCondition(() => privWin.innerWidth >= 1100);
  await SimpleTest.promiseFocus(privWin);
  await new Promise(r => privWin.requestAnimationFrame(() => privWin.requestAnimationFrame(r)));
  info(
    `Private clock rect=${JSON.stringify(privClockBtn.getBoundingClientRect())} urlbarOpen=${privWin.gURLBar.hasAttribute("open")} panels=${Array.from(privWin.document.querySelectorAll("panel, menupopup")).filter(n => n.state === "open" || n.state === "showing").map(n => n.id).join(",")}`
  );
  EventUtils.synthesizeMouseAtCenter(privClockBtn, {}, privWin);
  await TestUtils.waitForCondition(
    () => Boolean(privWin.document.getElementById("zoar-clock-private-notice")),
    "Private Browsing popup shows isolated privacy notice"
  );
  Assert.equal(
    privWin.document.getElementById("zoar-clock-alarm-list"),
    null,
    "Zero normal-profile alarm UI or data exposed in Private Browsing"
  );
  Assert.ok(
    !privWin.document
      .getElementById("zoar-clock-popup")
      .textContent.includes("Normal Profile Secret Alarm"),
    "Normal-profile alarm label never leaks into Private Browsing"
  );
  EventUtils.synthesizeKey("KEY_Escape", {}, privWin);
  await TestUtils.waitForCondition(
    () => !privWin.document.getElementById("zoar-clock-popup")
  );
});
