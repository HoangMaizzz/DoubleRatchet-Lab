import { useEffect, useRef, useState } from "react";
import type { ActionResult, SessionView } from "./types";
import { connectionFor, fingerprintShort, PanelHeading, Status, humanEvent } from "./ui";

interface Props {
  session: SessionView;
  selectedPacketId: string;
  busy: boolean;
  onSend: (sender: string, recipient: string, plaintext: string) => Promise<boolean>;
  onDeliver: (id: string) => Promise<ActionResult | null>;
  onNetwork: (name: string, values: Record<string, unknown>) => Promise<ActionResult | null>;
  onOpenPacket: (id: string) => void;
  onTimeline: () => void;
  action?: ActionResult;
}

export default function Conversation(props: Props) {
  const { session, busy } = props;
  const queue = session.queue;
  const reorder = (index: number, direction: -1 | 1) => {
    const next = index + direction;
    if (next < 0 || next >= queue.length) return;
    const ids = queue.map((item) => item.packet_id);
    [ids[index], ids[next]] = [ids[next], ids[index]];
    void props.onNetwork("reorder", { packet_ids: ids });
  };
  const latest = props.action?.trace.events.at(-1);
  const selected = session.packet_history.find((item) => item.packet_id === props.selectedPacketId);

  return <div className="conversation-layout">
    <div className="workspace-grid">
      <ChatPanel side="left" initialActor="Alice" initialContact="Bob" session={session}
        disabled={busy} onSend={props.onSend} />
      <section className="panel network-panel">
        <PanelHeading title="Network simulator" subtitle="Transport">
          <span className="count-pill">{queue.length} / {session.max_queue}</span>
        </PanelHeading>
        <div className="network-route" aria-label="Packet transport route">
          <span className={`route-node actor-${selected?.sender.toLowerCase() ?? "alice"}`}>{selected?.sender.slice(0, 1) ?? "A"}</span>
          <div className="route-line"><i /></div>
          <span className="route-glyph">◇</span>
          <div className="route-line"><i /></div>
          <span className={`route-node actor-${selected?.recipient.toLowerCase() ?? "bob"}`}>{selected?.recipient.slice(0, 1) ?? "B"}</span>
        </div>
        <div className="network-labels"><span>{selected?.sender ?? "Sender"}</span><span>Encrypted packets</span><span>{selected?.recipient ?? "Receiver"}</span></div>
        <div className="queue-list" aria-label="Packet queue">
          {queue.length === 0 ? <div className="empty-queue">
            <strong>Queue is clear</strong><p>Send a message with Auto deliver off to inspect it before delivery.</p>
          </div> : queue.map((packet, index) => <article key={packet.packet_id} data-packet-id={packet.packet_id}
            className={`queue-item ${packet.held ? "is-held" : ""} ${props.selectedPacketId === packet.packet_id ? "is-selected" : ""}`}>
            <button className="queue-main" onClick={() => props.onOpenPacket(packet.packet_id)}>
              <span className={`packet-icon ${packet.variant === "tampered" ? "tampered" : ""}`}>{packet.variant === "tampered" ? "!" : "◇"}</span>
              <span className="packet-route"><b>{packet.sender} → {packet.recipient}</b><code>{packet.packet_id}</code></span>
              <Status value={packet.held ? "held" : packet.variant === "tampered" ? "altered" : "queued"} />
            </button>
            <div className="queue-tools">
              <button aria-label={`Move ${packet.packet_id} earlier`} title="Move earlier" disabled={index === 0 || busy} onClick={() => reorder(index, -1)}>↑</button>
              <button aria-label={`Move ${packet.packet_id} later`} title="Move later" disabled={index === queue.length - 1 || busy} onClick={() => reorder(index, 1)}>↓</button>
              <button disabled={busy} onClick={() => void props.onNetwork("hold", { packet_id: packet.packet_id, held: !packet.held })}>{packet.held ? "Release" : "Hold"}</button>
              <button className="deliver-button" disabled={packet.held || busy} onClick={() => void props.onDeliver(packet.packet_id)}>Deliver →</button>
              <button className="danger-quiet" disabled={busy} onClick={() => void props.onNetwork("drop", { packet_id: packet.packet_id })}>Drop</button>
            </div>
          </article>)}
        </div>
        <div className="network-footer">
          <span>{session.packet_count} retained packets</span>
          <button className="button button-subtle" disabled={!props.selectedPacketId}
            onClick={() => props.onOpenPacket(props.selectedPacketId)}>Inspect selected packet</button>
        </div>
      </section>
      <ChatPanel side="right" initialActor="Bob" initialContact="Alice" session={session}
        disabled={busy} onSend={props.onSend} />
    </div>
    {latest && <section className="panel last-action">
      <div><p className="eyebrow">Latest recorded step</p><strong>{humanEvent(latest.type)}</strong>
        <span>{latest.actor ? `${latest.actor}${latest.contact ? ` → ${latest.contact}` : ""} · ` : ""}{latest.stage}</span></div>
      <Status value={latest.status} />
      <button className="button button-primary" onClick={props.onTimeline}>Explore recorded trace →</button>
    </section>}
  </div>;
}

function ChatPanel({ side, initialActor, initialContact, session, disabled, onSend }: {
  side: "left" | "right";
  initialActor: string;
  initialContact: string;
  session: SessionView;
  disabled: boolean;
  onSend: Props["onSend"];
}) {
  const [actor, setActor] = useState(initialActor);
  const [contact, setContact] = useState(initialContact);
  const [text, setText] = useState("");
  const [sending, setSending] = useState(false);
  const streamRef = useRef<HTMLDivElement>(null);
  const contacts = session.participants.filter((item) => item.name !== actor);
  const participant = session.participants.find((item) => item.name === actor);
  const verified = participant?.contacts.find((item) => item.name === contact);
  const connection = connectionFor(participant, contact)?.connection;
  const transcript = session.messages.filter((message) => {
    const outgoing = message.sender === actor && message.recipient === contact;
    const incoming = message.recipient === actor && message.sender === contact;
    return message.direction === "outgoing" ? outgoing : message.direction === "incoming" ? incoming : outgoing || incoming;
  });
  const bytes = new TextEncoder().encode(text).length;
  const canSend = Boolean(text.trim() && bytes <= 4096 && verified?.verified && !disabled && !sending);

  useEffect(() => {
    if (streamRef.current) streamRef.current.scrollTop = streamRef.current.scrollHeight;
  }, [transcript.length, actor, contact]);

  async function submit() {
    if (!canSend) return;
    setSending(true);
    const submitted = text;
    try {
      if (await onSend(actor, contact, submitted)) setText((value) => value === submitted ? "" : value);
    } finally { setSending(false); }
  }

  return <section className={`panel chat-panel ${side === "left" ? "alice-panel" : "bob-panel"} participant-${actor.toLowerCase()}`}>
    <div className="chat-heading">
      <div className="person-avatar">{actor[0]}</div>
      <div className="chat-identity">
        <label>Participant<select aria-label={`${side === "left" ? "Left" : "Right"} participant`} value={actor}
          onChange={(event) => {
            const next = event.target.value;
            setActor(next);
            if (next === contact) setContact(actor);
          }}>
          {session.participants.map((item) => <option key={item.name}>{item.name}</option>)}
        </select></label>
        <span className="verified-text">{verified?.verified ? "✓ Verified contact" : "Contact unavailable"}</span>
      </div>
      <label className="contact-select">Contact
        <select aria-label={`${actor} contact`} value={contact} onChange={(event) => setContact(event.target.value)}>
          {contacts.map((item) => <option key={item.name}>{item.name}</option>)}
        </select>
      </label>
    </div>
    <div className="chat-state-row">
      <span className="state-key" title={connection?.root_fp}>RK <code>{connection ? fingerprintShort(connection.root_fp) : "unset"}</code></span>
      <span>ns <b>{connection?.ns ?? "0"}</b></span>
      <span>nr <b>{connection?.nr ?? "0"}</b></span>
      <span>Cache <b>{connection?.skipped.length ?? 0}/32</b></span>
    </div>
    <div ref={streamRef} className="chat-stream" aria-label={`${actor} chat messages`}>
      {(session.message_count ?? 0) > (session.message_view_limit ?? 64) && <p className="muted-copy">Showing the most recent {session.message_view_limit} transcript entries in this sandbox.</p>}
      {transcript.length === 0 ? <div className="chat-empty">
        <p>Messages will appear here after the receiver authenticates a packet. Your outgoing packets also appear as soon as you send.</p>
      </div> : transcript.map((message, index) => {
        const outgoing = message.sender === actor;
        return <div key={`${message.packet_id}-${message.direction}-${index}`} className={`message-row ${outgoing ? "outgoing" : "incoming"}`}>
          <span className="message-author">{outgoing ? "You" : message.sender}</span>
          <div className="message-bubble">{message.text}</div>
          <Status value={message.status ?? "authenticated"} />
        </div>;
      })}
    </div>
    <form className="composer" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
      <textarea aria-label={`Message from ${actor}`} value={text} onChange={(event) => setText(event.target.value)}
        placeholder={`Message ${contact}…`} rows={2} maxLength={4096} disabled={disabled || sending}
        onKeyDown={(event) => {
          if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
            event.preventDefault();
            if (canSend) event.currentTarget.form?.requestSubmit();
          }
        }} />
      <div className="composer-bottom">
        <span className={bytes > 4096 ? "danger-text" : ""}>{bytes} / 4096 bytes</span>
        <button type="submit" className="button send-button" disabled={!canSend}>Encrypt &amp; send ↗</button>
      </div>
    </form>
  </section>;
}
