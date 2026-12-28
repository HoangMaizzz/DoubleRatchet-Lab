import { useState } from "react";
import type { ReactNode } from "react";
import type { ActionResult, ByteView, PacketSummary, PacketView, Scenario, SessionView, TraceEvent } from "./types";
import { EventVisual } from "./TraceViews";
import { Fingerprint, humanEvent, PanelHeading, showValue, Status } from "./ui";

type Encoding = "base64" | "hex";

function PacketPicker({ session, value, onSelect }: { session: SessionView; value: string; onSelect: (id: string) => void }) {
  return <label className="packet-picker">Sandbox packet
    <select aria-label="Select sandbox packet" value={value} onChange={(event) => onSelect(event.target.value)}>
      <option value="">Choose a packet</option>
      {session.packet_history.map((item) => <option key={item.packet_id} value={item.packet_id}>
        {item.packet_id} · {item.sender} → {item.recipient} · {item.status}
      </option>)}
    </select>
  </label>;
}

function base64ToHex(value: string) {
  return [...atob(value)].map((byte) => byte.charCodeAt(0).toString(16).padStart(2, "0")).join(" ");
}

function Bytes({ view, mode }: { view: ByteView; mode: Encoding }) {
  const [copyStatus, setCopyStatus] = useState("");
  const display = mode === "base64" ? view.value : base64ToHex(view.value);
  async function copy() {
    try {
      await navigator.clipboard.writeText(display);
      setCopyStatus("Copied");
    } catch { setCopyStatus("Select the bytes to copy"); }
  }
  return <div className="byte-display">
    <code>{display || "(empty)"}</code>
    <div><span>{view.byte_length} B</span><button onClick={() => void copy()} type="button">Copy</button></div>
    {copyStatus && <small role="status">{copyStatus}</small>}
  </div>;
}

function PacketValue({ value, mode }: { value: unknown; mode: Encoding }): ReactNode {
  if (typeof value === "number" || typeof value === "string") return <code className="plain-value">{String(value)}</code>;
  if (!value || typeof value !== "object") return <code>{showValue(value)}</code>;
  const object = value as Record<string, unknown>;
  if (object.type === "public_key") return <div className="public-key-value">
    <Fingerprint value={object.fingerprint} tone="purple" /><PacketValue value={object.value} mode={mode} />
  </div>;
  if (object.type === "ciphertext_tag") return <div className="nested-cipher">
    <span>Envelope ciphertext</span><PacketValue value={object.ciphertext} mode={mode} />
    <span>Envelope tag</span><PacketValue value={object.tag} mode={mode} />
  </div>;
  if (object.encoding === "base64" && typeof object.value === "string") return <Bytes view={object as unknown as ByteView} mode={mode} />;
  return <code>{showValue(value)}</code>;
}

const headerDescriptions: Record<string, string> = {
  dh: "Sender’s ratchet public key",
  n: "Message number in sending chain",
  pn: "Previous sending-chain length",
  receiver_iv: "Message AES-GCM nonce",
  v_gov: "Escrow ephemeral public key",
  c_gov: "Wrapped Message Key + tag",
  iv_gov: "Escrow AES-GCM nonce",
};

function traceForPacket(history: ActionResult[], action: ActionResult | undefined, event: TraceEvent | undefined, packetId: string) {
  // Earlier recordings and the selected recording up to its current event
  // are evidence for this packet. No events from another packet qualify.
  const index = action ? history.findIndex((item) => item.action_id === action.action_id) : history.length - 1;
  return history.slice(0, index + 1).flatMap((item) => item.trace.events.filter((recorded) =>
    recorded.packet_id === packetId && (item.action_id !== action?.action_id || !event || recorded.seq <= event.seq),
  ));
}

function PacketPipeline({ recorded }: { recorded: TraceEvent[] }) {
  const lastHeader = [...recorded].reverse().find((item) => item.type === "HEADER_VALIDATION_PASSED" || item.type === "HEADER_VALIDATION_REJECTED");
  const headerIndex = lastHeader ? recorded.indexOf(lastHeader) : -1;
  const attempt = headerIndex >= 0 ? recorded.slice(headerIndex) : [];
  const latestReceive = [...attempt].reverse().find((item) => item.type === "MESSAGE_AUTHENTICATED" || item.type === "RECEIVE_REJECTED");
  const stages = [
    { label: "Derive key", done: recorded.some((item) => item.type === "MESSAGE_KEY_DERIVED" && item.stage === "send") },
    { label: "Build header", done: recorded.some((item) => item.type === "HEADER_BUILT") },
    { label: "Encrypt", done: recorded.some((item) => item.type === "MESSAGE_ENCRYPTED") },
    { label: "Enqueue", done: recorded.some((item) => item.type === "PACKET_ENQUEUED" || item.type === "PACKET_TAMPERED") },
    { label: "Validate header", done: attempt.some((item) => item.type === "HEADER_VALIDATION_PASSED"), failed: attempt.some((item) => item.type === "HEADER_VALIDATION_REJECTED") },
    { label: "Authenticate", done: latestReceive?.type === "MESSAGE_AUTHENTICATED", failed: attempt.some((item) => item.type === "AUTHENTICATION_FAILED") },
  ];
  return <><div className="pipeline-row">
    {stages.map((stage) => <div key={stage.label} className={`pipeline-step ${stage.failed ? "failed" : stage.done ? "done" : ""}`}>
      <span>{stage.failed ? "×" : stage.done ? "✓" : "○"}</span><b>{stage.label}</b>
      <small>{stage.failed ? "Rejected" : stage.done ? "Recorded" : "No earlier event"}</small>
    </div>)}
  </div>{latestReceive?.status === "rejected" && <p className="event-error">{latestReceive.error?.code} {attempt.some((item) => item.type === "DECRYPT_ATTEMPTED") ? "" : "· stopped before AES-GCM"}</p>}</>;
}

export function PacketInspector({ session, packet, summary, selectedPacketId, onSelect, action, history, event, byteMode, onByteMode, error }: {
  session: SessionView; packet: PacketView | null; summary?: PacketSummary; selectedPacketId: string;
  onSelect: (id: string) => void; action?: ActionResult; history: ActionResult[]; event?: TraceEvent;
  byteMode: Encoding; onByteMode: (mode: Encoding) => void; error: string;
}) {
  const selectedEvent = event?.packet_id === selectedPacketId ? event : undefined;
  const headerActive = selectedEvent && (selectedEvent.type.startsWith("HEADER_") || selectedEvent.type === "PEER_DH_CHECKED");
  const bodyActive = selectedEvent && ["MESSAGE_ENCRYPTED", "DECRYPT_ATTEMPTED", "MESSAGE_AUTHENTICATED", "AUTHENTICATION_FAILED"].includes(selectedEvent.type);
  const activeField = selectedEvent?.type === "PACKET_TAMPERED" ? showValue(selectedEvent.details.field) : null;
  const recorded = traceForPacket(history, action, event, selectedPacketId);
  return <div className="page-stack">
    <section className="panel packet-top">
      <PanelHeading title="Packet inspector" subtitle="Canonical engine packet">
        <div className="inspector-actions">
          {summary && <Status value={summary.status} />}
          <button className={`seg-button ${byteMode === "base64" ? "active" : ""}`} aria-pressed={byteMode === "base64"} onClick={() => onByteMode("base64")}>Base64</button>
          <button className={`seg-button ${byteMode === "hex" ? "active" : ""}`} aria-pressed={byteMode === "hex"} onClick={() => onByteMode("hex")}>Hex</button>
        </div>
      </PanelHeading>
      <PacketPicker session={session} value={selectedPacketId} onSelect={onSelect} />
      {!packet ? <div className="blank-state"><h3>{selectedPacketId ? (error || "Loading packet…") : "Select a packet to inspect"}</h3>
        <p>Choose a queued, delivered, altered or rejected packet from the sandbox history.</p></div> : <>
        <div className="packet-meta-grid">
          <div><span>Packet ID</span><Fingerprint value={packet.metadata.packet_id} /></div>
          <div><span>Route</span><strong>{packet.metadata.sender} → {packet.metadata.recipient}</strong></div>
          <div><span>Variant</span><strong>{packet.metadata.variant}</strong>{packet.metadata.original_packet_id && <Fingerprint value={packet.metadata.original_packet_id} />}</div>
          <div><span>Header AAD SHA-256</span><Fingerprint value={packet.aad_sha256} /></div>
        </div>
        <section className="packet-fields">
          <h3>Header <small>Insertion order preserved · str(header)</small></h3>
          {packet.header_fields.map((field) => <div key={field.name} data-header-field={field.name}
            className={`packet-field ${headerActive || activeField?.startsWith(`header.${field.name}`) ? "field-active" : ""}`}>
            <div className="field-name"><code>{field.name}</code><span>{headerDescriptions[field.name]}</span></div>
            <div className="field-value"><PacketValue value={field.value} mode={byteMode} /></div>
          </div>)}
          {packet.missing_fields.length > 0 && <p className="event-error">Missing fields: {packet.missing_fields.join(", ")}</p>}
        </section>
        <section className={`packet-fields body-fields ${bodyActive ? "field-active" : ""}`}>
          <h3>AES-GCM body</h3>
          <div className={`packet-field ${activeField === "ciphertext" ? "field-active" : ""}`}><div className="field-name"><code>ciphertext</code><span>{packet.body.ciphertext.byte_length} bytes</span></div>
            <div className="field-value"><Bytes view={packet.body.ciphertext} mode={byteMode} /></div></div>
          <div className={`packet-field ${activeField === "tag" ? "field-active" : ""}`}><div className="field-name"><code>tag</code><span>{packet.body.tag.byte_length} bytes</span></div>
            <div className="field-value"><Bytes view={packet.body.tag} mode={byteMode} /></div></div>
        </section>
      </>}
    </section>
    {packet && <section className="panel pipeline">
      <PanelHeading title="Recorded packet processing" subtitle="Events through the selected playback step" />
      <PacketPipeline recorded={recorded} />
      {summary?.ever_delivered && <p className="muted-copy">This packet has authenticated at least once. Its latest transport status is {summary.status}.</p>}
      {selectedEvent && <EventVisual event={selectedEvent} action={action} />}
    </section>}
  </div>;
}

const tamperFields = [
  ["ciphertext", "Message ciphertext"], ["tag", "Message authentication tag"], ["header.n", "Header n"],
  ["header.pn", "Header pn"], ["header.dh", "Header DH public key"], ["header.receiver_iv", "Message IV"],
  ["header.v_gov", "Government ephemeral key"], ["header.c_gov.ciphertext", "Envelope ciphertext"],
  ["header.c_gov.tag", "Envelope tag"], ["header.iv_gov", "Envelope IV"],
];

export function SecurityLab({ session, scenarios, action, history, event, selectedPacketId, packet,
  onSelect, onOpenPacket, onScenario, onNetwork, onDeliver, onGovernment, busy }: {
  session: SessionView; scenarios: Scenario[]; action?: ActionResult; history: ActionResult[]; event?: TraceEvent;
  selectedPacketId: string; packet: PacketView | null; onSelect: (id: string) => void;
  onOpenPacket: (id: string) => void;
  onScenario: (id: string) => Promise<void>;
  onNetwork: (name: string, values: Record<string, unknown>) => Promise<ActionResult | null>;
  onDeliver: (id: string, override?: string) => Promise<ActionResult | null>;
  onGovernment: () => Promise<ActionResult | null>; busy: boolean;
}) {
  const [tamperField, setTamperField] = useState("ciphertext");
  const [destination, setDestination] = useState("");
  const selected = session.packet_history.find((item) => item.packet_id === selectedPacketId);
  const queued = session.queue.find((item) => item.packet_id === selectedPacketId);
  const original = session.packet_history.find((item) => item.packet_id === selected?.original_packet_id);
  const retryTarget = original ?? (selected?.variant === "original" ? selected : undefined);
  const recorded = traceForPacket(history, action, event, selectedPacketId);
  const unwrap = [...recorded].reverse().find((item) => item.type === "GOVERNMENT_KEY_RECOVERED");
  const wrapping = [...recorded].reverse().find((item) => item.type === "GOVERNMENT_WRAP_KEY_DERIVED");
  const governmentOutcome = [...recorded].reverse().find((item) => ["GOVERNMENT_DECRYPTED", "GOVERNMENT_ACCESS_REJECTED"].includes(item.type));
  const governmentPlaintext = history.find((item) => item.action_id === governmentOutcome?.action_id)?.result;
  const sendKey = recorded.find((item) => item.type === "MESSAGE_KEY_DERIVED" && item.stage === "send")?.details.message_key_fp;
  const recvKey = recorded.find((item) => item.type === "DECRYPT_ATTEMPTED")?.details.message_key_fp;
  const govKey = unwrap?.details.message_key_fp;
  const certificateEvents = action?.trace.events.slice(0, event?.seq ?? 0).filter((item) =>
    item.type === "CERTIFICATE_VERIFICATION" || item.type === "CONTACT_SAVED" || item.type === "CERTIFICATE_REJECTED");
  const certificateEvent = certificateEvents?.at(-1);
  const trustSteps = action?.trace.events.slice(0, event?.seq ?? 0) ?? [];
  const trustCounts = [
    ["CA key", trustSteps.filter((item) => item.type === "AUTHORITY_KEY_GENERATED" && item.details.role === "certificate_authority").length],
    ["Identities", trustSteps.filter((item) => item.type === "IDENTITY_KEY_GENERATED").length],
    ["Signed", trustSteps.filter((item) => item.type === "CERTIFICATE_SIGNED").length],
    ["Verified contacts", trustSteps.filter((item) => item.type === "CONTACT_SAVED").length],
  ] as const;
  const field = (name: string) => packet?.header_fields.find((item) => item.name === name)?.value;
  const govFp = (field("v_gov") as { fingerprint?: string } | undefined)?.fingerprint;
  const envelope = field("c_gov") as { ciphertext?: ByteView; tag?: ByteView } | undefined;
  const governmentIv = field("iv_gov") as ByteView | undefined;
  function mutate(name: string, values: Record<string, unknown> = {}) {
    void onNetwork(name, { packet_id: selectedPacketId, ...values });
  }
  return <div className="page-stack">
    <div className="two-col-panels">
      <section className="panel">
        <PanelHeading title="Certificate inspector" subtitle="Trust establishment" />
        <div className="ca-node"><div className="cert-avatar">CA</div><div><strong>Certificate authority</strong><Fingerprint value={session.authorities?.ca_public_fp} tone="purple" /></div></div>
        {trustCounts.some(([, count]) => count > 0) && <div className="trust-flow" aria-label="Recorded certificate setup">
          {trustCounts.map(([label, count]) => <div key={label} className={count ? "done" : ""}>
            <b>{count}</b><span>{label}</span>
          </div>)}
        </div>}
        <div className="certificate-list">
          {session.participants.map((participant) => <div className="certificate-row" key={participant.name}>
            <span className="cert-avatar">{participant.name[0]}</span>
            <div><strong>{participant.name}</strong><Fingerprint value={participant.identity_public_fp} short /></div>
            <span className="verified-text">{participant.contacts.filter((contact) => contact.verified).length} verified contacts</span>
            <small>{participant.contacts.filter((contact) => contact.verified).map((contact) => contact.name).join(", ")}</small>
          </div>)}
        </div>
        {certificateEvent && <div className="certificate-observation">
          <strong>{humanEvent(certificateEvent.type)} · step {certificateEvent.seq}</strong>
          <EventVisual event={certificateEvent} action={action} />
        </div>}
        <button className="button button-subtle" disabled={busy} onClick={() => void onScenario("S01")}>Run certificate verification scenario</button>
      </section>
      <section className="panel">
        <PanelHeading title="Packet controls" subtitle="Adversarial network" />
        <PacketPicker session={session} value={selectedPacketId} onSelect={onSelect} />
        <div className="security-actions">
          <label>Tamper field<select aria-label="Tamper field" value={tamperField} onChange={(e) => setTamperField(e.target.value)}>
            {tamperFields.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
          <button className="button button-warn" disabled={!selected || busy} onClick={() => mutate("tamper", { field: tamperField })}>Tamper packet copy</button>
          <div className="security-buttons">
            <button className="button button-subtle" disabled={!selected?.ever_delivered || Boolean(queued) || busy} onClick={() => mutate("replay")}>Replay</button>
            <button className="button button-subtle" disabled={!retryTarget || !["rejected", "dropped", "superseded"].includes(retryTarget.status) || busy} onClick={() => mutate("retry_original")}>Retry original</button>
            <button className="button button-subtle" disabled={!queued || busy} onClick={() => mutate("hold", { held: !queued?.held })}>{queued?.held ? "Release" : "Hold"}</button>
            <button className="button button-primary" disabled={!queued || queued.held || busy} onClick={() => void onDeliver(selectedPacketId)}>Deliver selected</button>
          </div>
          <label>Recipient override<select aria-label="Recipient override" value={destination} onChange={(e) => setDestination(e.target.value)}>
            <option value="">Original recipient</option>
            {session.participants.filter((item) => item.name !== selected?.sender && item.name !== selected?.recipient).map((person) => <option key={person.name}>{person.name}</option>)}
          </select></label>
          <button className="button button-subtle" disabled={!queued || queued.held || !destination || busy ||
            destination === selected?.sender || destination === selected?.recipient} onClick={() => void onDeliver(selectedPacketId, destination)}>Deliver to alternate recipient</button>
        </div>
        {selected && <p className="muted-copy">Latest status: <Status value={selected.status} /> · {selected.attempts} delivery attempts</p>}
        <p className="muted-copy">Tampering stages a distinct copy. Retry original restores the canonical packet from sandbox storage.</p>
      </section>
    </div>
    <section className="panel government-panel">
      <PanelHeading title="Government Access" subtitle="Lab key escrow">
        <div className="inspector-actions">
          <button className="button button-subtle" disabled={!selected} onClick={() => onOpenPacket(selectedPacketId)}>Inspect envelope</button>
          <button className="button button-warn" disabled={!selected || busy} onClick={() => void onGovernment()}>Recover selected packet</button>
        </div>
      </PanelHeading>
      <p className="escrow-label">{session.government_access_label}</p>
      <div className="government-flow">
        <div><h3>Government envelope</h3><span>Government public key</span><Fingerprint value={session.authorities?.government_public_fp} />
          <span>Ephemeral public key</span><Fingerprint value={govFp} />
          {governmentIv && <><span>Escrow IV · Base64</span><Fingerprint value={governmentIv.value} /></>}
          {envelope && <span>{envelope.ciphertext?.byte_length} B ciphertext · {envelope.tag?.byte_length} B tag</span>}</div>
        <div><h3>ECDH wrapping key</h3><Fingerprint value={wrapping?.details.wrap_key_fp} tone="purple" /><span>{wrapping ? "Derived in recorded operation" : "Awaiting recovery"}</span></div>
        <div><h3>Recovered Message Key</h3><Fingerprint value={govKey} tone="amber" />
          {typeof govKey === "string" && Boolean(sendKey || recvKey) && <span className="verified-text">{(!sendKey || sendKey === govKey) && (!recvKey || recvKey === govKey)
            ? `✓ Matches observed ${sendKey && recvKey ? "sender and receiver" : sendKey ? "sender" : "receiver"} key` : "Fingerprint mismatch"}</span>}</div>
        <div><h3>Authenticated plaintext</h3>
          {governmentOutcome?.type === "GOVERNMENT_DECRYPTED" ? <>
            <Status value="authenticated" />
            <strong className="recovered-text">{showValue(governmentPlaintext?.plaintext ?? (Array.isArray(governmentPlaintext?.outcomes) ? governmentPlaintext.outcomes[1] : undefined))}</strong>
          </> : governmentOutcome ? <><Status value="rejected" /><span>{governmentOutcome.error?.code}</span></> : <span>Awaiting authentication</span>}
        </div>
      </div>
    </section>
    <section className="panel scenario-panel">
      <PanelHeading title="Guided scenarios" />
      <div className="scenario-grid">{scenarios.map((scenario) => <button key={scenario.id} className="scenario-card" disabled={busy} onClick={() => void onScenario(scenario.id)}>
        <span className="scenario-id">{scenario.id}</span><strong>{scenario.title}</strong><p>{scenario.description}</p><span className="scenario-run">Run scenario →</span>
      </button>)}</div>
    </section>
  </div>;
}
