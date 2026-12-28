import { test, expect, type Page, type TestInfo, type Locator } from "@playwright/test";
import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { ActionResult, SessionView, TraceEvent } from "../src/types";

// The browser receives compact v2 snapshots. This helper only reads the
// server's recorded values for assertions; it does not alter any UI or API.
type WireResult = ActionResult & {
  trace: ActionResult["trace"] & {
    skipped_entries: Array<{ dh_public_fp: string; n: string; message_key_fp: string }>;
  };
};

async function state(page: Page): Promise<SessionView> {
  const response = await page.request.get("/api/session");
  expect(response.ok()).toBeTruthy();
  return response.json();
}

async function act(page: Page, endpoint: string, trigger: () => Promise<void>): Promise<WireResult> {
  const pending = page.waitForResponse((response) => new URL(response.url()).pathname === endpoint
    && response.request().method() === "POST");
  await trigger();
  const response = await pending;
  expect(response.status(), endpoint).toBe(200);
  const result = await response.json() as WireResult;
  await expect(page.locator(".revision-pill")).toHaveText(`rev ${result.revision_after}`);
  await expect(page.locator(".busy-line")).toHaveCount(0);
  expect(result.trace.status).toBe("complete");
  return result;
}

function tab(page: Page, name: string) {
  return page.getByRole("navigation", { name: "Observatory panels" }).getByRole("button", { name });
}
const queueRow = (page: Page, id: string) => page.locator(`[data-packet-id="${id}"]`);

async function clickAction(page: Page, endpoint: string, button: Locator) {
  return act(page, endpoint, () => button.click());
}

async function send(page: Page, sender: string, text: string) {
  const field = page.getByRole("textbox", { name: `Message from ${sender}`, exact: true });
  await field.fill(text);
  return act(page, "/api/actions/send", () => field.press("Enter"));
}

async function chooseStep(page: Page, event: TraceEvent) {
  await tab(page, "Event timeline").click();
  await page.locator(".timeline-event").nth(event.seq - 1).click();
  await expect(page.locator(".playback-count")).toContainText(`${event.seq} /`);
}

async function screenshot(page: Page, info: TestInfo, name: string) {
  const root = process.env.DRO_QA_SCREEN_DIR ?? info.outputDir;
  await mkdir(root, { recursive: true });
  // Let short transition animations settle, with no modification of UI state.
  await page.waitForTimeout(300);
  await page.screenshot({ path: join(root, `${info.project.name}-${name}.png`), animations: "disabled" });
}

async function fitsViewport(page: Page) {
  const size = await page.evaluate(() => ({
    document: document.documentElement.scrollWidth, viewport: window.innerWidth,
  }));
  expect(size.document).toBeLessThanOrEqual(size.viewport + 1);
}

const eventsOf = (result: ActionResult, type: string) => result.trace.events.filter((event) => event.type === type);
const packetId = (result: ActionResult) => String(result.result?.packet_id);
const connection = (view: SessionView, actor: string, contact: string) =>
  view.participants.find((item) => item.name === actor)?.connections.find((item) => item.contact === contact)?.connection;

test("free play, real transport, authentication, escrow and multi-party isolation", async ({ page }, info) => {
  const pageErrors: string[] = [];
  let creations = 0;
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("request", (request) => { if (request.method() === "POST" && new URL(request.url()).pathname === "/api/sessions") creations++; });
  await page.goto("/");
  await expect(page.getByRole("textbox", { name: "Message from Alice" })).toBeVisible();
  expect(creations).toBe(1);
  const initial = await state(page);
  expect(initial.revision).toBe(1);
  expect(initial.packet_count).toBe(0);
  await fitsViewport(page);

  await page.getByLabel("Auto deliver").check();
  const first = await send(page, "Alice", "Synthetic hello from Alice");
  expect(first.result?.received_plaintext).toBe("Synthetic hello from Alice");
  await expect(page.getByLabel("Bob chat messages")).toContainText("Synthetic hello from Alice");
  const reply = await send(page, "Bob", "Synthetic reply from Bob");
  expect(eventsOf(reply, "ROOT_KEY_UPDATED").filter((event) => event.stage === "receive")).toHaveLength(2);
  await expect(page.getByLabel("Alice chat messages")).toContainText("Synthetic reply from Bob");
  await send(page, "Alice", "Consecutive message one");
  const second = await send(page, "Alice", "Consecutive message two");
  expect(eventsOf(second, "DH_RATCHET_EXECUTED")).toHaveLength(0);
  await screenshot(page, info, "conversation");
  await tab(page, "Packet inspector").click();
  const ciphertext = second.packet_views[0].body.ciphertext.value;
  await expect(page.locator(".body-fields .packet-field").first().locator(".byte-display code")).toHaveText(ciphertext);
  await page.getByRole("button", { name: "Hex", exact: true }).click();
  const hex = Buffer.from(ciphertext, "base64").toString("hex").match(/../g)?.join(" ");
  await expect(page.locator(".body-fields .packet-field").first().locator(".byte-display code")).toHaveText(hex!);
  await page.getByRole("button", { name: "Base64", exact: true }).click();
  await page.getByLabel("Select sandbox packet").selectOption(packetId(first));
  await expect(page.locator(".body-fields .packet-field").first().locator(".byte-display code")).toHaveText(first.packet_views[0].body.ciphertext.value);
  await fitsViewport(page);
  await screenshot(page, info, "packet-inspector");

  await tab(page, "Conversation").click();
  await page.getByLabel("Auto deliver").uncheck();
  const a = await send(page, "Alice", "Manual message one");
  const b = await send(page, "Alice", "Manual message two");
  const c = await send(page, "Alice", "Manual message three");
  await screenshot(page, info, "manual-queue");
  await expect(page.getByLabel("Alice chat messages")).toContainText("Manual message one");
  await expect(page.getByLabel("Bob chat messages")).not.toContainText("Manual message one");
  await clickAction(page, "/api/network", queueRow(page, packetId(a)).getByRole("button", { name: "Hold", exact: true }));
  await expect(queueRow(page, packetId(a)).getByRole("button", { name: /Deliver/ })).toBeDisabled();
  await clickAction(page, "/api/network", queueRow(page, packetId(a)).getByRole("button", { name: "Release", exact: true }));
  await clickAction(page, "/api/network", page.getByRole("button", { name: `Move ${packetId(c)} earlier` }));
  await clickAction(page, "/api/network", page.getByRole("button", { name: `Move ${packetId(c)} earlier` }));
  expect((await state(page)).queue.map((item) => item.packet_id)).toEqual([packetId(c), packetId(a), packetId(b)]);
  const late = await clickAction(page, `/api/packets/${packetId(c)}/deliver`, queueRow(page, packetId(c)).getByRole("button", { name: /Deliver/ }));
  expect(connection(await state(page), "Bob", "Alice")?.skipped).toHaveLength(2);
  const cacheStep = eventsOf(late, "SKIPPED_KEY_STORED").at(-1)!;
  await chooseStep(page, cacheStep);
  await tab(page, "Ratchet explorer").click();
  await expect(page.getByLabel("Ratchet actor")).toHaveValue("Bob");
  await expect(page.getByLabel("Ratchet contact")).toHaveValue("Alice");
  await expect(page.locator(".selected-transition .cache-slots .occupied")).toHaveCount(2);
  await fitsViewport(page);
  await screenshot(page, info, "skipped-cache");
  await tab(page, "Conversation").click();
  await clickAction(page, `/api/packets/${packetId(a)}/deliver`, queueRow(page, packetId(a)).getByRole("button", { name: /Deliver/ }));
  expect(connection(await state(page), "Bob", "Alice")?.skipped).toHaveLength(1);
  await clickAction(page, `/api/packets/${packetId(b)}/deliver`, queueRow(page, packetId(b)).getByRole("button", { name: /Deliver/ }));
  expect(connection(await state(page), "Bob", "Alice")?.skipped).toHaveLength(0);

  const genuine = await send(page, "Alice", "Authentic synthetic original");
  const originalId = packetId(genuine);
  const beforeBob = connection(await state(page), "Bob", "Alice");
  await tab(page, "Security lab").click();
  await page.getByLabel("Select sandbox packet").selectOption(originalId);
  await page.getByLabel("Tamper field").selectOption("tag");
  const damaged = await clickAction(page, "/api/network", page.getByRole("button", { name: "Tamper packet copy" }));
  const damagedId = packetId(damaged);
  await expect(page.getByLabel("Select sandbox packet")).toHaveValue(damagedId);
  const reject = await clickAction(page, `/api/packets/${damagedId}/deliver`, page.getByRole("button", { name: "Deliver selected" }));
  expect(reject.error?.code).toBe("AUTHENTICATION_FAILED");
  expect(connection(await state(page), "Bob", "Alice")).toEqual(beforeBob);
  const authenticBytes = await page.request.get(`/api/packets/${originalId}`);
  expect((await authenticBytes.json()).packet).toEqual(genuine.packet_views[0]);
  await clickAction(page, "/api/network", page.getByRole("button", { name: "Retry original" }));
  await expect(page.getByLabel("Select sandbox packet")).toHaveValue(originalId);
  const accepted = await clickAction(page, `/api/packets/${originalId}/deliver`, page.getByRole("button", { name: "Deliver selected" }));
  expect(accepted.result?.received_plaintext).toBe("Authentic synthetic original");
  const committed = connection(await state(page), "Bob", "Alice");
  await clickAction(page, "/api/network", page.getByRole("button", { name: "Replay", exact: true }));
  const replay = await clickAction(page, `/api/packets/${originalId}/deliver`, page.getByRole("button", { name: "Deliver selected" }));
  expect(replay.error?.code).toBe("COUNTER_BEHIND");
  expect(connection(await state(page), "Bob", "Alice")).toEqual(committed);
  const escrow = await clickAction(page, "/api/government-access", page.getByRole("button", { name: "Recover selected packet" }));
  expect(escrow.result?.plaintext).toBe("Authentic synthetic original");
  const originalKey = eventsOf(genuine, "MESSAGE_KEY_DERIVED").find((item) => item.stage === "send")?.details.message_key_fp;
  expect(escrow.result?.message_key_fp).toBe(originalKey);
  await expect(page.locator(".government-panel")).toContainText("Authentic synthetic original");
  await expect(page.locator(".government-panel")).toContainText(String(originalKey));
  await screenshot(page, info, "government-access");
  await fitsViewport(page);

  await tab(page, "Conversation").click();
  await page.getByLabel("Alice contact").selectOption("Claire");
  await expect(page.getByLabel("Alice chat messages")).not.toContainText("Authentic synthetic original");
  await page.getByLabel("Auto deliver").check();
  await send(page, "Alice", "Claire-only synthetic message");
  await page.getByLabel("Right participant").selectOption("Claire");
  await page.getByLabel("Claire contact").selectOption("Alice");
  await expect(page.getByLabel("Claire chat messages")).toContainText("Claire-only synthetic message");
  expect(connection(await state(page), "Alice", "Claire")).not.toEqual(connection(await state(page), "Alice", "Bob"));
  await page.getByLabel("Auto deliver").uncheck();
  const dropped = await send(page, "Alice", "Drop this synthetic message");
  await clickAction(page, "/api/network", queueRow(page, packetId(dropped)).getByRole("button", { name: "Drop" }));
  expect((await state(page)).queue).toHaveLength(0);
  await page.getByRole("button", { name: "⛶ Present" }).click();
  await expect(page.locator(".app-shell")).toHaveClass(/presentation/);
  await fitsViewport(page);
  await page.getByRole("button", { name: "Exit presentation" }).click();
  await clickAction(page, "/api/session/reset", page.getByRole("button", { name: "↻ Reset" }));
  const reset = await state(page);
  expect(reset.packet_count).toBe(0);
  expect(reset.messages).toHaveLength(0);
  expect(reset.authorities?.ca_public_fp).not.toBe(initial.authorities?.ca_public_fp);
  await page.reload();
  await expect(page.getByRole("textbox", { name: "Message from Alice" })).toBeVisible();
  expect((await state(page)).revision).toBe(reset.revision);
  expect(creations).toBe(1);
  expect(pageErrors).toEqual([]);
});

test("all guided scenarios render real traces, and playback is side-effect free", async ({ page }, info) => {
  const pageErrors: string[] = [];
  const writes: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("request", (request) => { if (request.method() === "POST") writes.push(new URL(request.url()).pathname); });
  await page.goto("/");
  await expect(page.getByLabel("Guided scenario")).toBeVisible();
  for (let i = 1; i <= 14; i++) {
    const id = `S${String(i).padStart(2, "0")}`;
    await page.getByLabel("Guided scenario").selectOption(id);
    const result = await clickAction(page, `/api/scenarios/${id}/run`, page.getByRole("button", { name: "Run scenario", exact: true }));
    expect(result.result?.scenario_id).toBe(id);
    expect(result.status).toBe("ok");
    await expect(page.locator(".scenario-summary h2")).toContainText(id);
    await expect(page.locator(".timeline-event")).toHaveCount(result.trace.events.length);
    await fitsViewport(page);
    const beforePlayback = writes.length;
    if (id === "S01") {
      const rejected = eventsOf(result, "CERTIFICATE_REJECTED").at(-1)!;
      await chooseStep(page, rejected);
      await tab(page, "Security lab").click();
      await expect(page.locator(".certificate-observation")).toContainText("CERT_INVALID_SIGNATURE");
      await screenshot(page, info, "certificate");
    } else if (id === "S04") {
      const root = eventsOf(result, "ROOT_KEY_UPDATED").find((item) => item.details.step === "receive")!;
      await chooseStep(page, root);
      await tab(page, "Ratchet explorer").click();
      await expect(page.locator(".selected-transition")).toContainText(String(root.details.new_root_fp));
      await expect(page.locator(".selected-transition")).toContainText(String(root.details.chain_key_fp));
      await expect(page.locator(".ratchet-steps")).toContainText("Root Key Updated · send");
      await fitsViewport(page);
      await screenshot(page, info, "dh-root");
      await page.getByRole("button", { name: "⛶ Present" }).click();
      await fitsViewport(page);
      await screenshot(page, info, "presentation");
      await page.getByRole("button", { name: "Exit presentation" }).click();
    } else if (id === "S06") {
      const commit = eventsOf(result, "STATE_COMMITTED").filter((item) => item.actor === "Bob")[0];
      await chooseStep(page, commit);
      await expect(page.locator(".transition-panel .snapshot-card").last().locator(".cache-slots .occupied")).toHaveCount(2);
    } else if (id === "S08") {
      await chooseStep(page, eventsOf(result, "CANDIDATE_DISCARDED")[0]);
      await expect(page.locator(".transition-panel")).toContainText("Connection not initialized");
      await fitsViewport(page);
      await screenshot(page, info, "rollback");
    } else if (id === "S11") {
      const eviction = eventsOf(result, "SKIPPED_KEY_EVICTED")[0];
      await chooseStep(page, eviction);
      await expect(page.locator(".transition-panel")).toContainText(`Cache 32 → 31`);
      await page.getByRole("button", { name: "Previous event" }).click();
      await expect(page.locator(".playback-count")).toContainText(`${eviction.seq - 1} /`);
      await page.getByRole("button", { name: "Next event" }).click();
      await page.getByLabel("Playback speed").selectOption("4");
      await page.getByRole("button", { name: "Play timeline" }).click();
      await expect(page.locator(".playback-count")).not.toContainText(`${eviction.seq} /`);
      await page.getByRole("button", { name: "Pause timeline" }).click();
      await page.getByLabel("Seek event timeline").fill("0");
      await expect(page.locator(".playback-count")).toContainText("1 /");
      await page.getByRole("button", { name: "Instant" }).click();
      await expect(page.locator(".playback-count")).toContainText(`${result.trace.events.length} /`);
      // Playing from the final step restarts without executing the scenario.
      await page.getByRole("button", { name: "Play timeline" }).click();
      await expect(page.getByRole("button", { name: "Pause timeline" })).toBeVisible();
      await page.getByRole("button", { name: "Pause timeline" }).click();
      const download = page.waitForEvent("download");
      await page.getByRole("button", { name: "Export trace" }).click();
      const exported = await download;
      expect(exported.suggestedFilename()).toMatch(/^observatory-act_/);
      const traceText = await readFile((await exported.path())!, "utf-8");
      expect(JSON.parse(traceText).events).toHaveLength(result.trace.events.length);
      expect(traceText).not.toContain("Budget 0");
      expect(traceText).not.toContain('"private"');
      await screenshot(page, info, "timeline");
    } else if (id === "S13") {
      await page.getByRole("button", { name: "Instant" }).click();
      await tab(page, "Security lab").click();
      await expect(page.locator(".government-panel")).toContainText("Synthetic lab escrow");
      await expect(page.locator(".government-panel")).toContainText("Matches observed sender and receiver key");
    } else if (id === "S14") {
      expect(eventsOf(result, "RECEIVE_REJECTED")).toHaveLength(2);
    }
    expect(writes.length).toBe(beforePlayback);
    expect((await state(page)).revision).toBe(result.revision_after);
  }
  expect(pageErrors).toEqual([]);
});

test("recover from startup errors and stale action revisions without discarding the draft", async ({ page }) => {
  await page.route("**/api/session", (route) => route.abort());
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Retry connection" })).toBeVisible();
  await page.unroute("**/api/session");
  await page.getByRole("button", { name: "Retry connection" }).click();
  await expect(page.getByRole("textbox", { name: "Message from Alice" })).toBeVisible();
  const queued = await send(page, "Alice", "Conflict fixture");
  const external = await page.request.post("/api/network", { data: {
    expected_revision: queued.revision_after, action_id: `act_${"a".repeat(32)}`,
    action: "hold", packet_id: packetId(queued), held: true,
  } });
  expect(external.status()).toBe(200);
  const field = page.getByRole("textbox", { name: "Message from Alice" });
  await field.fill("Draft after another tab changes revision");
  await field.press("Enter");
  await expect(page.getByRole("alert")).toContainText("sandbox changed");
  await expect(page.locator(".revision-pill")).toHaveText(`rev ${queued.revision_after + 1}`);
  await expect(field).toHaveValue("Draft after another tab changes revision");
  await field.fill("🔑".repeat(1025));
  await expect(page.getByText("4100 / 4096 bytes")).toBeVisible();
  await expect(page.locator(".alice-panel").getByRole("button", { name: /Encrypt & send/ })).toBeDisabled();
  await page.setViewportSize({ width: 820, height: 900 });
  await fitsViewport(page);
  await page.setViewportSize({ width: 480, height: 800 });
  await fitsViewport(page);
});
