import { useEffect, useRef } from "react";
import type { ReactNode } from "react";
import type { ActionResult, ConnectionState, SessionView, StateSnapshot, TraceEvent } from "./types";
import { connectionFor, eventMatches, Fingerprint, humanEvent, PanelHeading, showValue, Status } from "./ui";

export function Playback(props: {
  history: ActionResult[];
  action?: ActionResult;
  index: number;
  playing: boolean;
  speed: number;
  onAction: (id: string) => void;
  onSeek: (index: number) => void;
  onToggle: () => void;
  onSpeed: (speed: number) => void;
}) {
  const events = props.action?.trace.events ?? [];
  const label = (item: ActionResult) => `${item.revision_after} · ${item.result?.scenario_id ?? humanEvent(item.action_type)}`;
  function exportTrace() {
    if (!props.action) return;
    // Export only the validated trace. Action results and session messages
    // contain synthetic plaintext and are deliberately excluded.
    const url = URL.createObjectURL(new Blob([JSON.stringify(props.action.trace, null, 2)], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `observatory-${props.action.action_id}.json`;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return <section className="panel playback-bar" aria-label="Trace playback">
    <label className="recording-picker">Recorded action
      <select aria-label="Recorded action" value={props.action?.action_id ?? ""} onChange={(event) => props.onAction(event.target.value)}>
        {!props.action && <option value="">No recording</option>}
        {props.history.map((item) => <option key={item.action_id} value={item.action_id}>{label(item)}</option>)}
      </select>
    </label>
    <div className="playback-controls">
      <button aria-label="Previous event" disabled={props.index <= 0 || events.length === 0} onClick={() => props.onSeek(props.index - 1)}>‹‹</button>
      <button className="play-toggle" aria-label={props.playing ? "Pause timeline" : "Play timeline"} disabled={events.length < 2}
        onClick={props.onToggle}>{props.playing ? "Ⅱ Pause" : "▶ Play"}</button>
      <button aria-label="Next event" disabled={props.index >= events.length - 1} onClick={() => props.onSeek(props.index + 1)}>››</button>
      <button disabled={!events.length} onClick={() => props.onSeek(events.length - 1)}>Instant</button>
      <label>Speed <select aria-label="Playback speed" value={props.speed} onChange={(event) => props.onSpeed(Number(event.target.value))}>
        {[0.5, 1, 2, 4].map((value) => <option key={value} value={value}>{value}×</option>)}
      </select></label>
    </div>
    <div className="seek-control">
      <input aria-label="Seek event timeline" type="range" min={0} max={Math.max(0, events.length - 1)}
        value={Math.min(props.index, Math.max(0, events.length - 1))} disabled={events.length < 2}
        onChange={(event) => props.onSeek(Number(event.target.value))} />
      <span className="playback-count">{events.length ? `${props.index + 1} / ${events.length}` : "No events"}</span>
    </div>
    <button className="button button-subtle export-button" disabled={!props.action} onClick={exportTrace}>Export trace</button>
  </section>;
}

function snapshotAt(action: ActionResult | undefined, id: string | null | undefined) {
  return id ? action?.trace.snapshots.find((snapshot) => snapshot.snapshot_id === id) : undefined;
}

function Card({ label, value, tone }: { label: string; value: unknown; tone?: string }) {
  return <div className={`flow-node ${tone ?? ""}`}>
    <span>{label}</span>
    <Fingerprint value={value} />
  </div>;
}

function Arrow() {
  return <svg className="flow-arrow" viewBox="0 0 52 22" aria-hidden="true">
    <path d="M2 11 H43 M35 3 L45 11 L35 19" />
  </svg>;
}

function Flow({ inputs, operation, outputs }: { inputs: ReactNode; operation: string; outputs: ReactNode }) {
  return <div className="key-flow">
    <div className="flow-column">{inputs}</div><Arrow />
    <div className="flow-operation">{operation}</div><Arrow />
    <div className="flow-column">{outputs}</div>
  </div>;
}

const stepDescriptions: Record<string, string> = {
  CANDIDATE_CREATED: "The engine starts a provisional connection state. Its values may change before authentication.",
  CERTIFICATE_VERIFICATION: "The CA verifies the signature over the actual certificate representation.",
  CONTACT_SAVED: "The verified public key is saved in the recipient’s contact list.",
  CERTIFICATE_REJECTED: "The certificate was rejected. The existing verified contact remains in place.",
  INITIAL_ROOT_DERIVED: "The two certified identity keys establish the initial root through the lab’s ECDH helper.",
  DH_AGREEMENT_COMPLETED: "An actual ECDH operation uses the local private key and peer public key. The shared value is shown by its fingerprint.",
  ROOT_KEY_UPDATED: "HKDF derives a new root and chain from the previous root and the actual DH result.",
  RATCHET_COUNTERS_RESET: "The candidate stores the previous send count in pn, resets ns and nr, and installs the received peer DH key.",
  DH_RATCHET_EXECUTED: "Both required root derivations have completed in the candidate connection. Authentication still determines commitment.",
  MESSAGE_KEY_DERIVED: "The current chain produces a Message Key for this specific message number.",
  CHAIN_ADVANCED: "Two domain-separated HMAC derivations produce the Message Key and next Chain Key.",
  HEADER_CORE_BUILT: "The sender records the real ratchet public key, counters and message IV.",
  HEADER_BUILT: "The complete header retains the insertion order used as AES-GCM associated data.",
  HEADER_VALIDATION_PASSED: "Header structure and ranges passed validation. The authentication tag has not yet been verified.",
  HEADER_VALIDATION_REJECTED: "Header validation rejected the packet before decryption.",
  MESSAGE_ENCRYPTED: "AES-GCM produced the actual ciphertext and authentication tag using the header as associated data.",
  DECRYPT_ATTEMPTED: "The receiver attempts authenticated decryption with the indicated Message Key.",
  MESSAGE_AUTHENTICATED: "AES-GCM verified the tag and recovered valid UTF-8 plaintext. The engine can now commit the receiving state.",
  AUTHENTICATION_FAILED: "The tag did not authenticate. The working state is discarded by the receive operation.",
  SKIPPED_KEY_LOOKUP: "The receiver checks the cache by peer DH public key and message number.",
  SKIPPED_KEY_STORED: "A skipped Message Key is retained for a possible late delivery.",
  SKIPPED_KEY_CONSUMED: "The provisional cache removes the matching key. The receive chain does not advance on this path.",
  SKIPPED_KEY_EVICTED: "The engine evicts the oldest entry before inserting another skipped key.",
  SKIP_RANGE_REJECTED: "The requested gap fails the engine’s counter or skip-budget check.",
  STATE_COMMITTED: "The engine commits its connection after the real protocol operation.",
  CANDIDATE_DISCARDED: "The committed connection is restored, including the original ordered skipped-key cache.",
  RECEIVE_REJECTED: "The actual receiving engine rejected this delivery.",
  GOVERNMENT_DH_AGREEMENT: "The lab government and ephemeral public key produce the actual ECDH shared value.",
  GOVERNMENT_WRAP_KEY_DERIVED: "The lab derives the AES wrapping key from the government shared value.",
  GOVERNMENT_KEY_RECOVERED: "The government envelope authenticated, recovering the genuine Message Key.",
  GOVERNMENT_DECRYPT_ATTEMPTED: "The recovered Message Key is used to authenticate the actual message body.",
  GOVERNMENT_DECRYPTED: "The government path authenticated the packet body and recovered synthetic plaintext.",
  GOVERNMENT_ACCESS_REJECTED: "The actual government recovery path stopped at the rejected step.",
};

function byteLength(value: unknown): string {
  if (value && typeof value === "object" && "byte_length" in value) return `${value.byte_length} bytes`;
  return "—";
}

function cipherLength(value: unknown): string {
  if (value && typeof value === "object" && "ciphertext" in value && "tag" in value)
    return `${byteLength(value.ciphertext)} ciphertext / ${byteLength(value.tag)} tag`;
  return "—";
}

function EventDiagram({ event, action }: { event: TraceEvent; action?: ActionResult }) {
  const d = event.details;
  if (event.type === "CHAIN_ADVANCED" || event.type === "MESSAGE_KEY_DERIVED") {
    return <Flow inputs={<Card label="Current chain key" value={d.previous_chain_fp} tone="purple" />}
      operation="HMAC-SHA256"
      outputs={<><Card label={`Message Key · n=${showValue(d.message_number)}`} value={d.message_key_fp} tone="amber" />
        {typeof d.next_chain_fp === "string" && <Card label="Next chain key" value={d.next_chain_fp} tone="green" />}</>} />;
  }
  if (event.type === "INITIAL_ROOT_DERIVED" || event.type === "DH_AGREEMENT_COMPLETED" || event.type === "GOVERNMENT_DH_AGREEMENT") {
    return <Flow inputs={<><Card label="Local public key" value={d.local_public_key_fp} /><Card label="Peer public key" value={d.peer_public_key_fp} /></>}
      operation="ECDH" outputs={<Card label={event.type === "INITIAL_ROOT_DERIVED" ? "Initial root" : "Derived shared value"} value={d.root_key_fp ?? d.shared_secret_fp} tone="purple" />} />;
  }
  if (event.type === "ROOT_KEY_UPDATED") {
    const agreement = action?.trace.events.slice(0, event.seq - 1).reverse().find((item) =>
      item.type === "DH_AGREEMENT_COMPLETED" && item.actor === event.actor && item.contact === event.contact
      && item.packet_id === event.packet_id && item.details.step === d.step,
    );
    return <Flow inputs={<><Card label="Previous root" value={d.previous_root_fp} tone="purple" />
      {agreement && <Card label="ECDH shared value" value={agreement.details.shared_secret_fp} />}</>}
      operation="HKDF" outputs={<><Card label="New root" value={d.new_root_fp} tone="purple" />
        <Card label={`${showValue(d.direction)} chain`} value={d.chain_key_fp} tone="green" /></>} />;
  }
  if (event.type === "MESSAGE_ENCRYPTED" || event.type === "DECRYPT_ATTEMPTED" || event.type === "GOVERNMENT_DECRYPT_ATTEMPTED") {
    const iv = d.iv as { value?: string } | undefined;
    return <Flow inputs={<><Card label="Message Key" value={d.message_key_fp} tone="amber" />
      <Card label={`IV · ${byteLength(d.iv)} · Base64`} value={iv?.value} />
      <Card label="Header AAD SHA-256" value={d.aad_sha256} /></>}
      operation={event.type === "MESSAGE_ENCRYPTED" ? "AES-GCM encrypt" : "AES-GCM verify"}
      outputs={<Card label={event.type === "MESSAGE_ENCRYPTED" ? "Encrypted output" : "Packet being checked"} value={cipherLength(d.ciphertext)} tone="green" />} />;
  }
  if (event.type === "CERTIFICATE_VERIFICATION") {
    return <Flow inputs={<><Card label="CA public key" value={d.ca_public_key_fp} /><Card label="Certificate public key" value={d.certificate_key_fp} /></>}
      operation="ECDSA verify" outputs={<Card label="Signature result" value={d.verified ? "Verified" : "Rejected"} tone={d.verified ? "green" : "danger"} />} />;
  }
  if (event.type === "GOVERNMENT_ENVELOPE_CREATED") {
    return <Flow inputs={<><Card label="Escrowed Message Key" value={d.message_key_fp} tone="amber" /><Card label="Wrapping key" value={d.wrap_key_fp} /></>}
      operation="AES-GCM wrap" outputs={<Card label="Actual envelope" value={cipherLength(d.envelope)} tone="green" />} />;
  }
  if (event.type === "GOVERNMENT_WRAP_KEY_DERIVED" || event.type === "GOVERNMENT_KEY_RECOVERED" || event.type === "GOVERNMENT_DECRYPTED") {
    return <Flow inputs={<Card label="Sandbox Government" value={event.packet_id} />}
      operation={event.type === "GOVERNMENT_WRAP_KEY_DERIVED" ? "HMAC" : "AES-GCM verify"}
      outputs={<Card label={event.type === "GOVERNMENT_WRAP_KEY_DERIVED" ? "Wrapping key" : "Recovered Message Key"} value={d.wrap_key_fp ?? d.message_key_fp} tone="amber" />} />;
  }
  if (event.type.startsWith("SKIPPED_KEY_")) {
    const left = snapshotAt(action, event.before_snapshot_id)?.connection?.skipped.length;
    return <Flow inputs={<Card label="Entry" value={d.message_key_fp ?? `n=${showValue(d.message_number)}`} tone="amber" />}
      operation={event.type === "SKIPPED_KEY_LOOKUP" ? (d.cache_hit ? "Cache hit" : "Cache miss") : humanEvent(event.type)}
      outputs={<Card label="Candidate cache" value={`${left === undefined ? "" : left + " → "}${showValue(d.cache_count)} / 32`} tone="purple" />} />;
  }
  if (event.type === "PEER_DH_CHECKED") {
    return <Flow inputs={<><Card label="Previous peer" value={d.previous_peer_fp} /><Card label="Incoming peer" value={d.incoming_peer_fp} /></>}
      operation="Compare DH keys" outputs={<Card label="Actual branch" value={d.changed ? "New DH ratchet" : "Same chain"} tone="purple" />} />;
  }
  const values = Object.entries(d).filter(([key, value]) => !key.endsWith("snapshot_id") && (value === null || typeof value !== "object")).slice(0, 6);
  return values.length ? <div className="event-values">{values.map(([key, value]) =>
    <Card key={key} label={key.replaceAll("_", " ")} value={value} tone={key.endsWith("_fp") ? "purple" : ""} />)}</div> : null;
}

export function EventVisual({ event, action }: { event?: TraceEvent; action?: ActionResult }) {
  if (!event) return <div className="empty-inline">Choose a recorded event to see its actual inputs, outputs and state.</div>;
  return <div className="event-visual" key={`${event.action_id}-${event.seq}`}>
    <div className="event-badges"><Status value={event.status} /><Status value={event.state_scope} />
      <span>{event.actor ?? event.origin}{event.contact ? ` → ${event.contact}` : ""}</span></div>
    <p className="step-description">{stepDescriptions[event.type] ?? `${humanEvent(event.type)} · ${event.stage}`}</p>
    <EventDiagram event={event} action={action} />
    {event.type === "CHAIN_ADVANCED" && <p className="muted-copy">
      {showValue(event.details.direction)} chain · n={showValue(event.details.message_number)} · {event.details.purpose === "skip" ? "Key derived for the skipped cache"
        : event.details.applied ? "Candidate chain advanced" : "Next chain staged for send commit"}
    </p>}
    {["DECRYPT_ATTEMPTED", "MESSAGE_AUTHENTICATED"].includes(event.type) && <p className="muted-copy">
      Message Key source: {showValue(event.details.key_source)}{event.type === "MESSAGE_AUTHENTICATED" ? " · authenticated" : ""}
    </p>}
    {event.error && <p className="event-error">{event.error.code}</p>}
  </div>;
}

function ScenarioHighlights({ action }: { action: ActionResult }) {
  const id = action.result?.scenario_id;
  if (id === "S03") {
    return <div className="comparison-grid">
      {action.packet_views.map((packet, index) => {
        const derivation = action.trace.events.find((item) => item.packet_id === packet.metadata.packet_id && item.type === "MESSAGE_KEY_DERIVED" && item.stage === "send");
        const iv = packet.header_fields.find((field) => field.name === "receiver_iv")?.value as { value?: string } | undefined;
        const authenticated = action.trace.events.some((item) => item.packet_id === packet.metadata.packet_id && item.type === "MESSAGE_AUTHENTICATED");
        return <div className="comparison-card" key={packet.metadata.packet_id}>
          <h3>Message {index + 1} <Status value={authenticated ? "authenticated" : "queued"} /></h3>
          <span>Message Key</span><Fingerprint value={derivation?.details.message_key_fp} tone="amber" />
          <span>Message IV · Base64</span><Fingerprint value={iv?.value} />
          <span>Ciphertext · Base64</span><Fingerprint value={packet.body.ciphertext.value} />
          <span>Recovered plaintext</span><strong>{showValue(action.result?.received_plaintext)}</strong>
        </div>;
      })}
    </div>;
  }
  if (id === "S06") {
    const commits = action.trace.events.filter((item) => item.type === "STATE_COMMITTED" && item.actor === "Bob" && item.details.operation === "receive");
    return <div className="delivery-sequence">
      {commits.map((item) => {
        const packet = action.packet_views.find((view) => view.metadata.packet_id === item.packet_id);
        const number = packet?.header_fields.find((field) => field.name === "n")?.value;
        const state = snapshotAt(action, item.after_snapshot_id)?.connection;
        return <div key={item.seq}><strong>Deliver message {Number(number) + 1}</strong><span>nr {state?.nr}</span><span>Committed cache {state?.skipped.length}</span></div>;
      })}
    </div>;
  }
  return null;
}

function CounterGrid({ state }: { state?: ConnectionState | null }) {
  return <div className="counter-grid">
    {[["ns · sent", state?.ns], ["nr · received", state?.nr], ["pn · previous", state?.pn], ["Skipped keys", state ? `${state.skipped.length}/${state.skipped_capacity}` : undefined]].map(([label, value]) =>
      <div className="counter-cell" key={label}><span>{label}</span><b>{value ?? "—"}</b></div>)}
  </div>;
}

function CacheView({ state, event }: { state?: ConnectionState | null; event?: TraceEvent }) {
  const entries = state?.skipped ?? [];
  const affected = event?.details.entry_dh_fp && event.details.entry_n !== undefined
    ? `${event.details.entry_dh_fp}:${event.details.entry_n}` : null;
  return <div className="cache-view">
    <div className="cache-title"><h3>Skipped Message Keys</h3><span>{entries.length} / {state?.skipped_capacity ?? 32}</span></div>
    <div className="cache-slots" aria-label="Skipped key cache occupancy">
      {Array.from({ length: state?.skipped_capacity ?? 32 }, (_, index) => {
        const entry = entries[index];
        const active = entry && `${entry.dh_public_fp}:${entry.n}` === affected;
        return <span key={index} className={`${entry ? "occupied" : ""} ${active ? "cache-active" : ""}`}
          title={entry ? `n=${entry.n} · ${entry.message_key_fp}` : "Empty slot"}>{entry ? entry.n : ""}</span>;
      })}
    </div>
    {entries.length > 0 && <div className="cache-list">
      {entries.map((entry) => <div className="cache-row" key={`${entry.dh_public_fp}:${entry.n}`}>
        <b>n={entry.n}</b><Fingerprint value={entry.dh_public_fp} short /><Fingerprint value={entry.message_key_fp} tone="amber" short />
      </div>)}
    </div>}
    {event?.type === "SKIPPED_KEY_CONSUMED" && <p className="muted-copy">Candidate removal of n={showValue(event.details.entry_n)}. A failed tag can restore this committed entry.</p>}
    {event?.type === "SKIPPED_KEY_EVICTED" && <p className="muted-copy">Oldest entry n={showValue(event.details.entry_n)} evicted from the candidate.</p>}
  </div>;
}

function SnapshotView({ snapshot, title, event }: { snapshot?: StateSnapshot; title: string; event?: TraceEvent }) {
  if (!snapshot) return <div className="snapshot-empty"><h3>{title}</h3><p>No snapshot was captured at this step.</p></div>;
  const state = snapshot.connection;
  return <div className="snapshot-card">
    <div className="snapshot-heading"><h3>{title}</h3><Status value={snapshot.scope} /></div>
    <p className="snapshot-owner">{snapshot.actor} → {snapshot.contact ?? "—"}</p>
    {!state ? <p className="empty-inline">Connection not initialized</p> : <>
      <div className="state-card-grid">
        <Card label="Root key" value={state.root_fp} tone="purple" />
        <Card label={`Local DH · ${state.local_key_role}`} value={state.local_public_fp} />
        <Card label="Peer DH" value={state.peer_public_fp} />
        <Card label="Sending chain" value={state.send_chain_fp} tone="amber" />
        <Card label="Receiving chain" value={state.recv_chain_fp} tone="green" />
      </div>
      <CounterGrid state={state} />
      <CacheView state={state} event={event} />
    </>}
  </div>;
}

function StateTransition({ action, event }: { action?: ActionResult; event?: TraceEvent }) {
  if (!event || !action) return null;
  const before = snapshotAt(action, event.before_snapshot_id);
  const after = snapshotAt(action, event.after_snapshot_id);
  if (!before && !after) return null;
  const diff = action.trace.diffs.find((item) => item.from_snapshot_id === event.before_snapshot_id && item.to_snapshot_id === event.after_snapshot_id);
  return <section className="panel transition-panel">
    <PanelHeading title="State transition" subtitle={`Recorded step ${event.seq}`}>
      {diff && <span className="count-pill">Cache {diff.before_count} → {diff.after_count}</span>}
    </PanelHeading>
    <div className="snapshot-grid">
      <SnapshotView snapshot={before} title="Before" />
      <SnapshotView snapshot={after} title="After" event={event} />
    </div>
    {diff && <div className="diff-grid">
      {diff.connection_change !== "none" && <p className="muted-copy">Connection {diff.connection_change}</p>}
      {diff.fields.map((field) => <div className="diff-row" key={field.path}>
        <code>{field.path.replace("connection.", "")}</code><Fingerprint value={field.before} /><b>→</b><Fingerprint value={field.after} />
      </div>)}
      {diff.cache_added.map((entry) => <div className="diff-row cache-add" key={`add-${entry.dh_public_fp}-${entry.n}`}>
        <code>Cache + n={entry.n}</code><span>Absent</span><b>→</b><Fingerprint value={entry.message_key_fp} tone="amber" />
      </div>)}
      {diff.cache_removed.map((entry) => <div className="diff-row cache-remove" key={`remove-${entry.dh_public_fp}-${entry.n}`}>
        <code>Cache − n={entry.n}</code><Fingerprint value={entry.message_key_fp} /><b>→</b><span>Absent</span>
      </div>)}
      {diff.cache_updated?.map((item) => <div className="diff-row" key={item.path}><code>{item.path}</code><Fingerprint value={item.before} /><b>→</b><Fingerprint value={item.after} /></div>)}
      {diff.connection_change === "none" && !diff.fields.length && !diff.cache_added.length && !diff.cache_removed.length && !diff.cache_updated?.length &&
        <p className="muted-copy">The recorded connection values are unchanged.</p>}
    </div>}
  </section>;
}

function StateSummary({ action, event }: { action?: ActionResult; event?: TraceEvent }) {
  const before = snapshotAt(action, event?.before_snapshot_id);
  const after = snapshotAt(action, event?.after_snapshot_id);
  if (!before && !after) return null;
  const summary = (row: StateSnapshot | undefined, label: string) => <div>
    <span>{label}</span>
    {row ? <><Status value={row.scope} />
      {row.connection ? <>
        <Fingerprint value={row.connection.root_fp} short tone="purple" />
        <small>ns {row.connection.ns} · nr {row.connection.nr} · pn {row.connection.pn} · cache {row.connection.skipped.length}</small>
      </> : <strong>Connection not initialized</strong>}
    </> : <small>No recorded snapshot</small>}
  </div>;
  return <div className="state-summary">{summary(before, "Before")}<Arrow />{summary(after, "After")}</div>;
}

function RootSequence({ action, event, onSeek }: { action?: ActionResult; event?: TraceEvent; onSeek: (index: number) => void }) {
  if (!event || !action || event.type !== "ROOT_KEY_UPDATED" || event.stage !== "receive") return null;
  const same = action.trace.events.filter((item) => item.actor === event.actor && item.contact === event.contact
    && item.packet_id === event.packet_id);
  const header = same.filter((item) => item.type === "HEADER_VALIDATION_PASSED" && item.seq <= event.seq).at(-1);
  const nextHeader = same.find((item) => item.type.startsWith("HEADER_VALIDATION_") && item.seq > event.seq);
  const roots = same.filter((item) => item.type === "ROOT_KEY_UPDATED" && item.stage === "receive"
    && item.seq > (header?.seq ?? 0) && item.seq < (nextHeader?.seq ?? Infinity));
  return <div className="root-sequence" aria-label="Recorded DH root derivation sequence">
    {roots.map((item, index) => <button className={`root-step ${item.seq === event.seq ? "active" : ""}`}
      key={item.seq} onClick={() => onSeek(item.seq - 1)}>
      <span>{index + 1}. {item.details.direction === "receive" ? "Receiving root" : "New sending root"}</span>
      <Fingerprint value={item.details.new_root_fp} short tone="purple" />
      <small>{item.seq > event.seq ? "Later recorded step" : item.seq === event.seq ? "Selected step" : "Earlier recorded step"}</small>
    </button>)}
  </div>;
}

function RatchetSteps({ action, event, actor, contact, onSeek }: {
  action?: ActionResult; event?: TraceEvent; actor: string; contact: string; onSeek: (index: number) => void;
}) {
  const recorded = action?.trace.events.filter((item) => eventMatches(item, actor, contact) &&
    ["CANDIDATE_CREATED", "RATCHET_COUNTERS_RESET", "DH_AGREEMENT_COMPLETED", "ROOT_KEY_UPDATED", "DH_KEY_GENERATED",
      "DH_RATCHET_EXECUTED", "CHAIN_ADVANCED", "SKIPPED_KEY_STORED", "SKIPPED_KEY_CONSUMED",
      "SKIPPED_KEY_EVICTED", "STATE_COMMITTED", "CANDIDATE_DISCARDED"].includes(item.type)) ?? [];
  return <section className="panel ratchet-steps">
    <PanelHeading title="Recorded ratchet steps" subtitle={`${actor} → ${contact}`}><span className="count-pill">{recorded.length}</span></PanelHeading>
    <div className="step-list">{recorded.map((item) => <button key={item.seq}
      className={`ratchet-step ${item.seq === event?.seq ? "active" : ""}`}
      onClick={() => onSeek(item.seq - 1)}>
      <span>{item.seq}</span><strong>{humanEvent(item.type)}{item.type === "ROOT_KEY_UPDATED" ? ` · ${showValue(item.details.direction)}` : ""}</strong><Status value={item.state_scope} />
    </button>)}</div>
    {!recorded.length && <p className="empty-inline">No ratchet transitions for this contact in the selected recording.</p>}
  </section>;
}

export function RatchetExplorer({ session, action, event, actor, contact, followTrace, onActor, onContact, onFollow, onSeek }: {
  session: SessionView; action?: ActionResult; event?: TraceEvent;
  actor: string; contact: string; followTrace: boolean;
  onActor: (value: string) => void; onContact: (value: string) => void; onFollow: (value: boolean) => void;
  onSeek: (index: number) => void;
}) {
  const participant = session.participants.find((item) => item.name === actor);
  const committed = connectionFor(participant, contact);
  const relevant = event && eventMatches(event, actor, contact) ? event : undefined;
  const captured = relevant ? snapshotAt(action, relevant.after_snapshot_id) : undefined;
  const earlier = action?.trace.events.slice(0, event?.seq ?? 0).reverse()
    .find((item) => eventMatches(item, actor, contact) && item.after_snapshot_id);
  const visible = followTrace ? captured ?? snapshotAt(action, earlier?.after_snapshot_id) : committed;
  const displayed = visible?.connection;
  return <div className="page-stack">
    <section className="panel explorer-header">
      <PanelHeading title="Ratchet explorer" subtitle={followTrace ? "Recorded connection at the selected step" : "Live committed connection"}>
        <div className="explorer-selects">
          <label>Actor<select aria-label="Ratchet actor" value={actor} onChange={(e) => onActor(e.target.value)}>
            {session.participants.map((person) => <option key={person.name}>{person.name}</option>)}
          </select></label>
          <label>Contact<select aria-label="Ratchet contact" value={contact} onChange={(e) => onContact(e.target.value)}>
            {session.participants.filter((person) => person.name !== actor).map((person) => <option key={person.name}>{person.name}</option>)}
          </select></label>
          <label>State<select aria-label="Ratchet state view" value={followTrace ? "recorded" : "live"} onChange={(e) => onFollow(e.target.value === "recorded")}>
            <option value="recorded">Recorded step</option><option value="live">Live committed</option>
          </select></label>
        </div>
      </PanelHeading>
    </section>
    <div className="explorer-overview">
      <section className="panel selected-transition">
        <PanelHeading title={relevant ? humanEvent(relevant.type) : "Select a ratchet step"} subtitle="Actual inputs and outputs" />
        <EventVisual event={relevant} action={action} />
        <RootSequence action={action} event={relevant} onSeek={onSeek} />
        {visible && <CacheView state={displayed} event={relevant} />}
      </section>
      <section className="panel explorer-top">
      <div className="protocol-map">
        <div className="map-actor"><div className={`map-avatar actor-${actor.toLowerCase()}`}>{actor[0]}</div><strong>{actor}</strong>
          <span>Local {displayed?.local_key_role ?? "identity"}</span><Fingerprint value={displayed?.local_public_fp ?? participant?.identity_public_fp} short /></div>
        <div className="map-center">
          <div className={`map-chain ${relevant?.details.direction === "send" ? "active-flow" : ""}`}><span>Sending chain</span><Arrow /><Fingerprint value={displayed?.send_chain_fp} short tone="amber" /></div>
          <div className="map-root"><span>Root</span><Fingerprint value={displayed?.root_fp} tone="purple" /></div>
          <div className={`map-chain receiving ${relevant?.details.direction === "receive" ? "active-flow" : ""}`}><span>Receiving chain</span><Arrow /><Fingerprint value={displayed?.recv_chain_fp} short tone="green" /></div>
        </div>
        <div className="map-actor"><div className={`map-avatar actor-${contact.toLowerCase()}`}>{contact[0]}</div><strong>{contact}</strong><span>Peer DH</span>
          <Fingerprint value={displayed?.peer_public_fp} short /></div>
      </div>
      {visible ? <div className="view-caption"><Status value={visible.scope} /><span>{followTrace ? "Captured at or before the selected event" : "Current published state"}</span></div>
        : <p className="empty-inline">No connection snapshot for this pair at the selected step.</p>}
      <CounterGrid state={displayed} />
      </section>
    </div>
    <RatchetSteps action={action} event={event} actor={actor} contact={contact} onSeek={onSeek} />
    <StateTransition action={action} event={relevant} />
  </div>;
}

export function Timeline({ action, event, index, onSeek, onOpenPacket, onExplorer }: {
  action?: ActionResult; event?: TraceEvent; index: number;
  onSeek: (index: number) => void; onOpenPacket: (id: string) => void; onExplorer: () => void;
}) {
  const listRef = useRef<HTMLDivElement>(null);
  const events = action?.trace.events ?? [];
  useEffect(() => {
    const list = listRef.current;
    const selected = list?.querySelector<HTMLElement>(".timeline-event.active");
    if (!list || !selected) return;
    const container = list.getBoundingClientRect();
    const item = selected.getBoundingClientRect();
    if (item.top < container.top) list.scrollTop -= container.top - item.top;
    else if (item.bottom > container.bottom) list.scrollTop += item.bottom - container.bottom;
  }, [index, action?.action_id]);
  return <div className="page-stack">
    {action?.action_type === "scenario" && <section className="panel scenario-summary">
      <PanelHeading title={`${showValue(action.result?.scenario_id)} · ${showValue(action.result?.title)}`}><Status value={action.status} /></PanelHeading>
      <p>{showValue(action.result?.explanation)}</p>
      {Array.isArray(action.result?.outcomes) && action.result.outcomes.length > 0 && <div className="scenario-outcomes">
        {action.result.outcomes.map((item, position) => <code key={position}>{showValue(item)}</code>)}
      </div>}
      <ScenarioHighlights action={action} />
    </section>}
    <div className="timeline-layout">
      <section className="panel timeline-main">
        <PanelHeading title="Recorded event timeline" subtitle={`${events.length} events`}><Status value={action?.status ?? "idle"} /></PanelHeading>
        <div className="timeline-list" ref={listRef}>
          {events.map((item, i) => <button key={item.seq} aria-current={i === index ? "step" : undefined}
            className={`timeline-event ${i === index ? "active" : ""} ${item.status === "rejected" ? "event-rejected" : ""}`} onClick={() => onSeek(i)}>
            <span className="timeline-index">{item.seq}</span>
            <span className="timeline-mark">{item.status === "rejected" ? "×" : item.origin === "engine" ? "●" : "◇"}</span>
            <span className="timeline-event-copy"><b>{humanEvent(item.type)}</b><small>{item.actor ?? item.origin}{item.contact ? ` → ${item.contact}` : ""} · {item.stage}</small></span>
            <Status value={item.status} />
          </button>)}
        </div>
        {!events.length && <p className="empty-inline">Send a message, run a scenario or reset to record a trace.</p>}
      </section>
      <aside className="panel event-inspector">
        <PanelHeading title={event ? humanEvent(event.type) : "No event selected"} subtitle="Selected step" />
        <EventVisual event={event} action={action} />
        <StateSummary action={action} event={event} />
        {event && <>
          <div className="event-links">
            {event.packet_id && <button className="button button-subtle" onClick={() => onOpenPacket(event.packet_id!)}>Inspect packet</button>}
            {event.actor && event.contact && event.actor !== "Government" && <button className="button button-subtle" onClick={onExplorer}>Open ratchet explorer</button>}
          </div>
          <details className="event-source">
            <summary>Source and sanitized event data</summary>
            <dl className="event-meta"><dt>Function</dt><dd>{event.source.function}</dd><dt>Code anchor</dt><dd>{event.source.anchor}</dd><dt>Packet</dt><dd>{event.packet_id ?? "—"}</dd></dl>
            <pre className="detail-json">{JSON.stringify(event.details, null, 2)}</pre>
          </details>
        </>}
      </aside>
    </div>
    <StateTransition action={action} event={event} />
  </div>;
}
