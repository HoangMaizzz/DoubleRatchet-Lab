import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError, createActionId, getAction, getPacket, getScenarios,
  loadOrCreateSession, postAction, refreshSession,
} from "./api";
import Conversation from "./Conversation";
import { PacketInspector, SecurityLab } from "./PacketSecurity";
import { Playback, RatchetExplorer, Timeline } from "./TraceViews";
import type { ActionResult, PacketResponse, Scenario, SessionView } from "./types";

type Tab = "conversation" | "explorer" | "packets" | "security" | "timeline";
const tabs: { id: Tab; label: string; icon: string }[] = [
  { id: "conversation", label: "Conversation", icon: "◉" },
  { id: "explorer", label: "Ratchet explorer", icon: "⌘" },
  { id: "packets", label: "Packet inspector", icon: "▤" },
  { id: "security", label: "Security lab", icon: "⬡" },
  { id: "timeline", label: "Event timeline", icon: "◷" },
];

const errors: Record<string, string> = {
  AUTHENTICATION_FAILED: "Authentication failed. The receiver’s committed state was preserved.",
  COUNTER_BEHIND: "This message counter is behind the committed ratchet state.",
  SKIP_LIMIT_EXCEEDED: "The packet exceeds the engine’s skipped key limit.",
  REVISION_CONFLICT: "The sandbox changed or the action ID was already used.",
  SESSION_EXPIRED: "This sandbox expired. Start a new lab session.",
  SESSION_NOT_FOUND: "The lab session is no longer available.",
  TRACE_FAILED: "The trace collector failed. Staged state was discarded.",
  INPUT_INVALID: "That action is invalid for the selected packet or participant.",
  RATE_LIMITED: "The lab reached its action, packet, or session limit.",
  STORAGE_UNAVAILABLE: "The session store is temporarily unavailable. Refresh before continuing.",
  ACTION_OUTCOME_UNKNOWN: "The action outcome could not be confirmed. Review the refreshed state before retrying the same action.",
  INTERNAL_ERROR: "The backend could not complete that action.",
};

function errorText(cause: unknown): string {
  if (cause instanceof ApiError) return errors[cause.code] ?? `${cause.code} · HTTP ${cause.status}`;
  return "The Observatory could not complete the request. Check the local backend and retry.";
}

const HISTORY_LIMIT = 8;
const isExpired = (cause: unknown) => cause instanceof ApiError && [401, 410].includes(cause.status);

export default function App() {
  const [session, setSession] = useState<SessionView | null>(null);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [history, setHistory] = useState<ActionResult[]>([]);
  const [activeActionId, setActiveActionId] = useState("");
  const [activeTab, setActiveTab] = useState<Tab>("conversation");
  const [scenarioId, setScenarioId] = useState("free-play");
  const [selectedPacketId, setSelectedPacketId] = useState("");
  const [packetDetails, setPacketDetails] = useState<PacketResponse | null>(null);
  const [packetError, setPacketError] = useState("");
  const [eventIndex, setEventIndex] = useState(0);
  const [actor, setActor] = useState("Alice");
  const [contact, setContact] = useState("Bob");
  const [followTrace, setFollowTrace] = useState(true);
  const [automaticDelivery, setAutomaticDelivery] = useState(false);
  const [presentationMode, setPresentationMode] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [byteMode, setByteMode] = useState<"base64" | "hex">("base64");
  const [busy, setBusy] = useState(false);
  const [needsRefresh, setNeedsRefresh] = useState(false);
  const [expired, setExpired] = useState(false);
  const [error, setError] = useState("");
  const [toast, setToast] = useState("");
  const [bootAttempt, setBootAttempt] = useState(0);
  const busyRef = useRef(false);
  const pendingRef = useRef<{ signature: string; body: Record<string, unknown> } | null>(null);

  const action = history.find((item) => item.action_id === activeActionId) ?? history.at(-1);
  const events = action?.trace.events ?? [];
  const currentEvent = events[eventIndex];
  const selectedPacket = session?.packet_history.find((packet) => packet.packet_id === selectedPacketId);
  const capturedPacket = [...history].reverse().flatMap((item) => item.packet_views)
    .find((packet) => packet.metadata.packet_id === selectedPacketId);
  const packet = packetDetails?.packet.metadata.packet_id === selectedPacketId
    ? packetDetails.packet : capturedPacket ?? null;

  const chooseEvent = useCallback((record: ActionResult | undefined, index: number) => {
    const next = Math.min(Math.max(index, 0), Math.max(0, (record?.trace.events.length ?? 0) - 1));
    setEventIndex(next);
    const event = record?.trace.events[next];
    if (event?.actor && event.contact && ["Alice", "Bob", "Claire", "Dave"].includes(event.actor)
        && ["Alice", "Bob", "Claire", "Dave"].includes(event.contact) && event.actor !== event.contact) {
      setActor(event.actor);
      setContact(event.contact);
      setFollowTrace(true);
    }
    if (event?.packet_id) setSelectedPacketId(event.packet_id);
  }, []);

  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const loaded = await loadOrCreateSession();
        const available = await getScenarios();
        const recorded = loaded.action ? [loaded.action] : await Promise.all(
          (loaded.session.recent_action_ids ?? []).map(getAction),
        );
        if (!live) return;
        setSession(loaded.session);
        setScenarios(available.scenarios);
        setHistory(recorded);
        setActiveActionId(recorded.at(-1)?.action_id ?? "");
        chooseEvent(recorded.at(-1), 0);
        setSelectedPacketId(loaded.session.packet_history.at(-1)?.packet_id ?? "");
        setError("");
        setExpired(false);
        setNeedsRefresh(false);
      } catch (cause) {
        if (live) setError(errorText(cause));
      }
    })();
    return () => { live = false; };
  }, [bootAttempt, chooseEvent]);

  useEffect(() => {
    if (!playing || !action) return;
    const timer = window.setTimeout(() => {
      const next = Math.min(eventIndex + 1, events.length - 1);
      chooseEvent(action, next);
      if (next >= events.length - 1) setPlaying(false);
    }, 900 / speed);
    return () => window.clearTimeout(timer);
  }, [action, chooseEvent, events.length, eventIndex, playing, speed]);

  useEffect(() => {
    if (!selectedPacketId || !selectedPacket || capturedPacket) return;
    let live = true;
    void getPacket<PacketResponse>(selectedPacketId)
      .then((value) => {
        if (live) { setPacketDetails(value); setPacketError(""); }
      })
      .catch((cause) => {
        if (live) { setPacketDetails(null); setPacketError(errorText(cause)); }
      });
    return () => { live = false; };
  }, [selectedPacketId, selectedPacket, capturedPacket, session?.revision]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(""), 4200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const applyRefreshedSession = useCallback(async (fresh: SessionView, previous: SessionView) => {
    const newWorkspace = fresh.sandbox_id !== previous.sandbox_id
      || fresh.authorities?.ca_public_fp !== previous.authorities?.ca_public_fp;
    if (newWorkspace) {
      const recorded = await Promise.all((fresh.recent_action_ids ?? []).map(getAction));
      setHistory(recorded);
      setActiveActionId(recorded.at(-1)?.action_id ?? "");
      chooseEvent(recorded.at(-1), 0);
      setSelectedPacketId(fresh.packet_history.at(-1)?.packet_id ?? "");
    }
    setSession(fresh);
    setNeedsRefresh(false);
    setExpired(false);
  }, [chooseEvent]);

  const refresh = useCallback(async () => {
    if (!session || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      await applyRefreshedSession(await refreshSession(), session);
      setError("");
    } catch (cause) {
      setError(errorText(cause));
      setExpired(isExpired(cause));
      setNeedsRefresh(true);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [applyRefreshedSession, session]);

  const runAction = useCallback(async (path: string, payload: Record<string, unknown>): Promise<ActionResult | null> => {
    if (!session || busyRef.current || needsRefresh || expired) return null;
    busyRef.current = true;
    setBusy(true);
    setPlaying(false);
    setError("");
    const signature = JSON.stringify([path, payload]);
    const body = pendingRef.current?.signature === signature ? pendingRef.current.body : {
      expected_revision: session.revision, action_id: createActionId(), ...payload,
    };
    pendingRef.current = null;
    try {
      const recorded = await postAction(path, body);
      const replacement = recorded.action_type === "reset" || recorded.action_type === "scenario";
      const published = recorded;
      setHistory((items) => [...(replacement ? [] : items.filter((item) => item.action_id !== published.action_id)), published].slice(-HISTORY_LIMIT));
      setActiveActionId(recorded.action_id);
      chooseEvent(recorded, replacement ? 0 : recorded.trace.events.length - 1);
      const produced = recorded.result?.packet_id;
      if (typeof produced === "string") setSelectedPacketId(produced);
      else if (replacement) setSelectedPacketId(recorded.packet_views[0]?.metadata.packet_id ?? "");
      if (replacement) setPacketDetails(null);
      if (recorded.status === "rejected") {
        const code = recorded.error?.code ?? "INPUT_INVALID";
        setToast(errors[code] ?? code);
      } else if (recorded.result?.delivery_status === "authenticated") {
        setToast("Packet authenticated and delivered");
      } else {
        setToast(replacement ? "Fresh sandbox and recorded trace ready" : "Action recorded");
      }
      try {
        const fresh = await refreshSession();
        // This action already installed its own replacement trace.
        if (fresh.revision === recorded.revision_after) {
          setSession(fresh);
          setNeedsRefresh(false);
        } else {
          await applyRefreshedSession(fresh, session);
        }
      } catch (cause) {
        setNeedsRefresh(true);
        setExpired(isExpired(cause));
        setError("Action recorded. " + errorText(cause));
      }
      return recorded;
    } catch (cause) {
      setError(errorText(cause));
      if (cause instanceof ApiError && cause.code === "ACTION_OUTCOME_UNKNOWN") {
        pendingRef.current = { signature, body };
      }
      if (isExpired(cause)) {
        setExpired(true);
        setNeedsRefresh(true);
      } else if (!(cause instanceof ApiError) || cause.status === 409 || cause.status >= 500) {
        try {
          await applyRefreshedSession(await refreshSession(), session);
        } catch (refreshCause) {
          setNeedsRefresh(true);
          setExpired(isExpired(refreshCause));
        }
      }
      return null;
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, [applyRefreshedSession, chooseEvent, expired, needsRefresh, session]);

  const send = async (sender: string, recipient: string, plaintext: string) =>
    Boolean(await runAction("/api/actions/send", { sender, recipient, plaintext, automatic: automaticDelivery }));
  const deliver = async (packetId: string, recipientOverride?: string) =>
    runAction(`/api/packets/${encodeURIComponent(packetId)}/deliver`, { recipient_override: recipientOverride ?? null });
  const network = async (name: string, values: Record<string, unknown>) => runAction("/api/network", { action: name, ...values });
  const scenario = async (id: string) => {
    setScenarioId(id);
    if (id !== "free-play" && await runAction(`/api/scenarios/${id}/run`, {})) setActiveTab("timeline");
  };
  const reset = async () => {
    if (await runAction("/api/session/reset", {})) {
      setScenarioId("free-play");
      setActor("Alice");
      setContact("Bob");
      setActiveTab("conversation");
    }
  };
  const startNew = () => {
    pendingRef.current = null;
    setPlaying(false);
    setSession(null);
    setError("");
    setHistory([]);
    setSelectedPacketId("");
    setPacketDetails(null);
    setActiveTab("conversation");
    setScenarioId("free-play");
    setBootAttempt((value) => value + 1);
  };

  const openPacket = (id: string) => { setSelectedPacketId(id); setActiveTab("packets"); };
  const selectAction = (id: string) => {
    setPlaying(false);
    setActiveActionId(id);
    chooseEvent(history.find((item) => item.action_id === id), 0);
  };
  const seek = (index: number) => { setPlaying(false); chooseEvent(action, index); };
  const togglePlay = () => {
    if (playing) { setPlaying(false); return; }
    if (eventIndex >= events.length - 1) chooseEvent(action, 0);
    setPlaying(events.length > 1);
  };

  if (!session) {
    return <div className="boot-screen">
      <div className="boot-mark">DR</div>
      <h1>Double Ratchet Observatory</h1>
      <p role={error ? "alert" : "status"}>{error || "Starting a private synthetic sandbox…"}</p>
      {error && <button className="button button-primary" onClick={startNew}>Retry connection</button>}
    </div>;
  }
  const disabled = busy || needsRefresh || expired;
  const chosenScenario = scenarios.find((item) => item.id === scenarioId);

  return <main className={`app-shell ${presentationMode ? "presentation" : ""}`}>
    <header className="topbar">
      <div className="brand-lockup">
        <div className="brand-mark" aria-hidden="true">DR</div>
        <div><h1 className="brand-name">Double Ratchet <span>Observatory</span></h1><div className="brand-subtitle">Interactive protocol lab</div></div>
      </div>
      <div className="top-controls">
        <label className="scenario-picker">Workspace
          <select aria-label="Guided scenario" value={scenarioId} onChange={(event) => setScenarioId(event.target.value)}>
            <option value="free-play">Free play</option>
            {scenarios.map((item) => <option key={item.id} value={item.id}>{item.id} · {item.title}</option>)}
          </select>
        </label>
        {scenarioId !== "free-play" && <button className="button button-primary" onClick={() => void scenario(scenarioId)} disabled={disabled}>Run scenario</button>}
        <button className="button button-subtle" onClick={() => void reset()} disabled={disabled}>↻ Reset</button>
        <button className={`button ${presentationMode ? "button-active" : "button-subtle"}`}
          aria-pressed={presentationMode} onClick={() => setPresentationMode((value) => !value)}>
          {presentationMode ? "Exit presentation" : "⛶ Present"}
        </button>
        <span className="revision-pill" aria-label={`Session revision ${session.revision}`}>rev {session.revision}</span>
      </div>
    </header>
    {error && <div className="error-banner" role="alert">
      <span>{error}</span>
      {expired ? <button className="button button-primary" onClick={startNew}>New sandbox</button>
        : needsRefresh ? <button className="button button-subtle" disabled={busy} onClick={() => void refresh()}>Refresh state</button>
        : <button aria-label="Dismiss error" onClick={() => setError("")}>×</button>}
    </div>}
    {toast && <div className="toast" role="status">{toast}</div>}
    <nav className="tabbar" aria-label="Observatory panels">
      {tabs.map((tab) => <button key={tab.id} className={`tab ${activeTab === tab.id ? "selected" : ""}`}
        onClick={() => setActiveTab(tab.id)} aria-current={activeTab === tab.id ? "page" : undefined}>
        <span aria-hidden="true">{tab.icon}</span>{tab.label}
      </button>)}
      <div className="tab-spacer" />
      <label className="switch-label"><input type="checkbox" checked={automaticDelivery}
        onChange={(event) => setAutomaticDelivery(event.target.checked)} /><span className="switch" /><span>Auto deliver</span></label>
    </nav>
    {busy && <div className="busy-line" role="status" aria-label="Executing action"><span /></div>}
    {chosenScenario && activeTab === "conversation" && <div className="scenario-note">{chosenScenario.description}</div>}
    {activeTab !== "conversation" && <Playback
      history={history} action={action} index={eventIndex} playing={playing} speed={speed}
      onAction={selectAction} onSeek={seek} onToggle={togglePlay} onSpeed={setSpeed} />}

    {activeTab === "conversation" && <Conversation key={session.authorities?.ca_public_fp ?? session.sandbox_id} session={session} selectedPacketId={selectedPacketId}
      busy={disabled} onSend={send} onDeliver={deliver} onNetwork={network} onOpenPacket={openPacket}
      onTimeline={() => setActiveTab("timeline")} action={action} />}
    {activeTab === "explorer" && <RatchetExplorer session={session} action={action} event={currentEvent}
      actor={actor} contact={contact} followTrace={followTrace}
      onActor={(value) => { setActor(value); if (contact === value) setContact(session.participants.find((item) => item.name !== value)?.name ?? ""); setFollowTrace(false); }}
      onContact={(value) => { setContact(value); setFollowTrace(false); }}
      onFollow={setFollowTrace} onSeek={seek} />}
    {activeTab === "packets" && <PacketInspector session={session} packet={packet} summary={selectedPacket}
      selectedPacketId={selectedPacketId} onSelect={setSelectedPacketId} action={action} history={history}
      event={currentEvent} byteMode={byteMode} onByteMode={setByteMode} error={packetError} />}
    {activeTab === "security" && <SecurityLab session={session} scenarios={scenarios} action={action}
      history={history} event={currentEvent} selectedPacketId={selectedPacketId} packet={packet}
      onSelect={setSelectedPacketId} onOpenPacket={openPacket} onScenario={scenario} onNetwork={network} onDeliver={deliver}
      onGovernment={() => runAction("/api/government-access", { packet_id: selectedPacketId })} busy={disabled} />}
    {activeTab === "timeline" && <Timeline action={action} event={currentEvent} index={eventIndex}
      onSeek={seek} onOpenPacket={openPacket} onExplorer={() => setActiveTab("explorer")} />}
    <footer className="footer-line">
      <span><i className="dot-green" /> Synthetic sandbox only</span>
      <span>Engine · project2/src/messenger.py</span>
      <span>Session expires at {new Date(session.expires_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
    </footer>
  </main>;
}
