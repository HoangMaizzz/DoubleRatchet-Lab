import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import App from "./App";
import Conversation from "./Conversation";
import { PacketInspector } from "./PacketSecurity";
import { postAction } from "./api";
import type { ActionResult, PacketView, SessionCreation, SessionView, TraceEvent } from "./types";

const event = (seq: number, type: string): TraceEvent => ({
  schema_version: 1,
  seq,
  sandbox_id: "sbx_test",
  action_id: "act_00000000000000000000000000000001",
  packet_id: null,
  actor: "Alice",
  contact: "Bob",
  origin: "engine",
  type,
  stage: "send",
  source: { function: "MessengerClient.send_message", anchor: "messenger.py:send" },
  state_scope: "candidate",
  status: "ok",
  error: null,
  before_snapshot_id: null,
  after_snapshot_id: null,
  details: {},
});

const action = (revision: number, types: string[]): ActionResult => ({
  schema_version: 1,
  sandbox_id: "sbx_test",
  action_id: "act_00000000000000000000000000000001",
  action_type: "send",
  status: "ok",
  error: null,
  state_effect: "committed_change",
  revision_before: revision - 1,
  revision_after: revision,
  packet_views: [],
  result: { delivery_status: "queued", packet_id: "pkt_0001_test" },
  committed_before: [],
  committed_after: [],
  trace: {
    schema_version: 1,
    sandbox_id: "sbx_test",
    action_id: "act_00000000000000000000000000000001",
    status: "complete",
    first_seq: types.length ? 1 : null,
    last_seq: types.length || null,
    events: types.map((type, index) => event(index + 1, type)),
    snapshots: [],
    diffs: [],
  },
});

const session = (revision = 1, messages: SessionView["messages"] = []): SessionView => ({
  schema_version: 1,
  sandbox_id: "sbx_test",
  revision,
  expires_at: 4_000_000_000,
  participants: ["Alice", "Bob", "Claire", "Dave"].map((name) => ({
    name,
    identity_public_fp: `pk_${name.toLowerCase()}`,
    contacts: ["Alice", "Bob", "Claire", "Dave"].filter((contact) => contact !== name).map((contact) => ({
      name: contact, verified: true, public_key_fp: `pk_${contact.toLowerCase()}`,
    })),
    connections: [],
  })),
  queue: [],
  packet_history: [],
  messages,
  packet_count: 0,
  max_queue: 64,
  government_access_label: "Lab-specific key escrow — not standard Signal Double Ratchet.",
});

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
}

describe("Double Ratchet Observatory UI", () => {
  afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

  it("creates a sandbox, sends through the action API, and plays the recorded trace", async () => {
    const createdAction = action(1, ["SANDBOX_CREATED"]);
    const createPayload: SessionCreation = { session: session(), action: createdAction, expires_in_seconds: 3600 };
    const sendAction = action(2, ["MESSAGE_KEY_DERIVED", "MESSAGE_ENCRYPTED"]);
    let latest = session();
    let sendBody: Record<string, unknown> | undefined;
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url === "/api/session" && latest.revision === 1 && !sendBody) return jsonResponse({ error: { code: "SESSION_NOT_FOUND" } }, 401);
      if (url === "/api/session") return jsonResponse(latest);
      if (url === "/api/sessions") return jsonResponse(createPayload, 201);
      if (url === "/api/scenarios") return jsonResponse({ scenarios: [] });
      if (url === "/api/actions/send" && method === "POST") {
        sendBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        latest = session(2, [
          { packet_id: "pkt_0001_test", sender: "Alice", recipient: "Bob", text: String(sendBody.plaintext), direction: "outgoing", status: "authenticated" },
          { packet_id: "pkt_0001_test", sender: "Alice", recipient: "Bob", text: String(sendBody.plaintext), direction: "incoming", status: "authenticated" },
        ]);
        return jsonResponse(sendAction);
      }
      throw new Error(`Unexpected API request ${method} ${url}`);
    }));

    render(<App />);
    const composer = await screen.findByLabelText("Message from Alice");
    expect(screen.getByText(/Double Ratchet/)).toBeInTheDocument();
    fireEvent.change(composer, { target: { value: "hello from Alice" } });
    fireEvent.click(screen.getAllByRole("button", { name: /Encrypt & send/i })[0]);
    await waitFor(() => expect(sendBody?.plaintext).toBe("hello from Alice"));
    expect(sendBody?.sender).toBe("Alice");
    expect(sendBody?.recipient).toBe("Bob");
    expect(sendBody?.automatic).toBe(false);
    expect(await screen.findAllByText("hello from Alice")).toHaveLength(2);
    expect(screen.getByText("rev 2")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("combobox", { name: "Alice contact" }), { target: { value: "Claire" } });
    expect(screen.getByText(/Messages will appear here after the receiver authenticates a packet/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Event timeline/i }));
    expect(screen.getByText("Message Key Derived")).toBeInTheDocument();
    expect(screen.getAllByText("Message Encrypted")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Previous event" }));
    expect(screen.getByText(/SELECTED STEP/i)).toBeInTheDocument();
  });

  it("shows normalized action errors and resets through the API", async () => {
    let created = false;
    let latest = session();
    const resetAction = { ...action(2, ["SANDBOX_RESET"]), action_type: "reset", result: { reset: true } };
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url === "/api/session") {
        return created ? jsonResponse(latest) : jsonResponse({ error: { code: "SESSION_NOT_FOUND" } }, 401);
      }
      if (url === "/api/sessions") {
        created = true;
        return jsonResponse({ session: latest, action: action(1, ["SANDBOX_CREATED"]), expires_in_seconds: 3600 }, 201);
      }
      if (url === "/api/scenarios") return jsonResponse({ scenarios: [] });
      if (url === "/api/actions/send" && method === "POST") {
        return jsonResponse({ error: { category: "infrastructure", code: "TRACE_FAILED" } }, 503);
      }
      if (url === "/api/session/reset" && method === "POST") {
        latest = session(2);
        return jsonResponse(resetAction);
      }
      throw new Error(`Unexpected API request ${method} ${url}`);
    }));

    render(<App />);
    const composer = await screen.findByLabelText("Message from Alice");
    fireEvent.change(composer, { target: { value: "will be rolled back" } });
    fireEvent.click(screen.getAllByRole("button", { name: /Encrypt & send/i })[0]);
    expect(await screen.findByRole("alert")).toHaveTextContent(/trace collector failed/i);
    await waitFor(() => expect(composer).toHaveValue("will be rolled back"));
    fireEvent.click(screen.getAllByRole("button", { name: /Reset/i })[0]);
    expect(await screen.findByText("rev 2")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows queued plaintext only to the sender and preserves the draft after a failed send", async () => {
    const queued = session(2, [{ packet_id: "pkt_0001_test", sender: "Alice", recipient: "Bob", text: "queued fixture", direction: "outgoing", status: "queued" }]);
    const send = vi.fn(async () => false);
    render(<Conversation session={queued} selectedPacketId="" busy={false} onSend={send}
      onDeliver={async () => null} onNetwork={async () => null} onOpenPacket={() => {}} onTimeline={() => {}} />);
    expect(screen.getByLabelText("Alice chat messages")).toHaveTextContent("queued fixture");
    expect(screen.getByLabelText("Bob chat messages")).not.toHaveTextContent("queued fixture");
    const composer = screen.getByLabelText("Message from Alice");
    fireEvent.change(composer, { target: { value: "keep this draft" } });
    fireEvent.click(screen.getAllByRole("button", { name: /Encrypt & send/i })[0]);
    await waitFor(() => expect(send).toHaveBeenCalledWith("Alice", "Bob", "keep this draft"));
    expect(composer).toHaveValue("keep this draft");
  });

  it("scopes packet authentication evidence to the selected packet rather than the last unrelated event", () => {
    const packet: PacketView = {
      schema_version: 1, metadata: { packet_id: "pkt_selected", sandbox_id: "sbx_test",
        created_action_id: "act_00000000000000000000000000000001", sender: "Alice", recipient: "Bob",
        variant: "original", original_packet_id: null },
      header_fields: [], missing_fields: [],
      body: { type: "ciphertext_tag", ciphertext: { encoding: "base64", value: "AQI=", byte_length: 2 },
        tag: { encoding: "base64", value: "AwQ=", byte_length: 2 } },
      aad_sha256: "0".repeat(64),
    };
    const record = action(2, ["MESSAGE_ENCRYPTED", "HEADER_VALIDATION_PASSED", "MESSAGE_AUTHENTICATED"]);
    record.trace.events.forEach((item) => { item.packet_id = "pkt_other"; });
    const { container } = render(<PacketInspector session={session()} packet={packet} selectedPacketId="pkt_selected"
      onSelect={() => {}} action={record} history={[record]} event={record.trace.events.at(-1)}
      byteMode="base64" onByteMode={() => {}} error="" />);
    expect(container.querySelectorAll(".pipeline-step.done")).toHaveLength(0);
    expect(screen.getByText("AQI=")).toBeInTheDocument();
  });

  it("retries an ambiguous transport failure using the exact same action ID and revision", async () => {
    const result = action(2, ["MESSAGE_ENCRYPTED"]);
    const body = { expected_revision: 1, action_id: result.action_id, sender: "Alice", recipient: "Bob", plaintext: "fixture" };
    const requests: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      requests.push(String(init?.body));
      if (requests.length === 1) throw new TypeError("Response lost");
      return jsonResponse(result);
    }));
    expect(await postAction("/api/actions/send", body)).toEqual(result);
    expect(requests).toEqual([JSON.stringify(body), JSON.stringify(body)]);
  });
});
