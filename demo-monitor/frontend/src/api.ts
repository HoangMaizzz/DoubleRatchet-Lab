import type { ActionResult, ConnectionState, Scenario, SessionCreation, SessionView, SkippedKeyEntry, StateSnapshot } from "./types";

export class ApiError extends Error {
  constructor(public readonly code: string, public readonly status: number) {
    super(code);
  }
}

export function createActionId(): string {
  return `act_${crypto.randomUUID().replaceAll("-", "")}`;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...init.headers,
    },
  });
  const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok) {
    const error = data.error as { code?: string } | undefined;
    throw new ApiError(error?.code ?? "INTERNAL_ERROR", response.status);
  }
  return data as T;
}

type WireSnapshot = Omit<StateSnapshot, "connection"> & {
  connection: (Omit<ConnectionState, "skipped"> & { skipped_refs: number[] }) | null;
};
type WireAction = Omit<ActionResult, "trace"> & {
  trace: Omit<ActionResult["trace"], "snapshots"> & {
    snapshots: WireSnapshot[];
    skipped_entries: SkippedKeyEntry[];
  };
};

// Expand the version 2 wire table into the explicit snapshot structure used
// by the explorer and exported version 1 sanitized traces.
function expandAction(action: ActionResult | WireAction): ActionResult {
  if (action.trace.schema_version === 1) return action as ActionResult;
  const { skipped_entries, snapshots, ...trace } = (action as WireAction).trace;
  if (trace.schema_version !== 2 || !Array.isArray(skipped_entries)) throw new ApiError("TRACE_FAILED", 502);
  return {
    ...action,
    trace: {
      ...trace,
      schema_version: 1,
      snapshots: snapshots.map((snapshot) => {
        if (!snapshot.connection) return { ...snapshot, connection: null };
        const { skipped_refs, ...connection } = snapshot.connection;
        return {
          ...snapshot,
          connection: {
            ...connection,
            skipped: skipped_refs.map((ref) => {
              const entry = skipped_entries[ref];
              if (!Number.isInteger(ref) || !entry) throw new ApiError("TRACE_FAILED", 502);
              return entry;
            }),
          },
        };
      }),
    },
  };
}

let loadingSession: Promise<{ session: SessionView; action?: ActionResult }> | null = null;

export function loadOrCreateSession(): Promise<{ session: SessionView; action?: ActionResult }> {
  // React StrictMode mounts effects twice in development. Share the in-flight
  // create request so it cannot allocate two different owner sessions.
  loadingSession ??= loadSession().finally(() => { loadingSession = null; });
  return loadingSession;
}

async function loadSession(): Promise<{ session: SessionView; action?: ActionResult }> {
  try {
    return { session: await request<SessionView>("/api/session") };
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 401 && error.status !== 410) throw error;
  }
  const created = await request<SessionCreation>("/api/sessions", { method: "POST", body: "{}" });
  return { session: created.session, action: expandAction(created.action) };
}

export function refreshSession(): Promise<SessionView> {
  return request<SessionView>("/api/session");
}

export function getScenarios(): Promise<{ scenarios: Scenario[] }> {
  return request("/api/scenarios");
}

export async function postAction(path: string, body: Record<string, unknown>): Promise<ActionResult> {
  const init = { method: "POST", body: JSON.stringify(body) };
  const canBeAmbiguous = (error: unknown) => error instanceof TypeError
    || error instanceof ApiError && error.code === "STORAGE_UNAVAILABLE";
  try {
    return expandAction(await request<ActionResult | WireAction>(path, init));
  } catch (error) {
    // A lost HTTP response may follow a successful CAS. Retry the identical
    // action ID and revision once, never create a new send on a transport retry.
    if (!canBeAmbiguous(error)) throw error;
    try {
      return expandAction(await request<ActionResult | WireAction>(path, init));
    } catch (retryError) {
      if (!canBeAmbiguous(retryError)) throw retryError;
      try {
        return await getAction(String(body.action_id));
      } catch {
        throw new ApiError("ACTION_OUTCOME_UNKNOWN", 503);
      }
    }
  }
}

export function getPacket<T>(packetId: string): Promise<T> {
  return request<T>(`/api/packets/${encodeURIComponent(packetId)}`);
}

export async function getAction(actionId: string): Promise<ActionResult> {
  return expandAction(await request<ActionResult | WireAction>(`/api/actions/${encodeURIComponent(actionId)}`));
}
