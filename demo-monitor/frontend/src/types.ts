export type JsonObject = Record<string, unknown>;

export interface TraceEvent {
  schema_version: number;
  seq: number;
  sandbox_id: string;
  action_id: string;
  packet_id: string | null;
  actor: string | null;
  contact: string | null;
  origin: "engine" | "controller" | "network";
  type: string;
  stage: string;
  source: { function: string; anchor: string };
  state_scope: "none" | "candidate" | "committed";
  status: "ok" | "rejected" | "error";
  error: { category: string; code: string } | null;
  before_snapshot_id: string | null;
  after_snapshot_id: string | null;
  details: JsonObject;
}

export interface TraceCollection {
  schema_version: number;
  sandbox_id: string;
  action_id: string;
  status: "complete" | "incomplete";
  first_seq: number | null;
  last_seq: number | null;
  events: TraceEvent[];
  snapshots: StateSnapshot[];
  diffs: StateDiff[];
}

export interface StateSnapshot {
  snapshot_id: string;
  actor: string;
  contact: string | null;
  scope: string;
  connection: ConnectionState | null;
  identity_public_fp: string | null;
  verified_contact_fp: string | null;
}

export interface ConnectionState {
  root_fp: string;
  local_public_fp: string;
  local_key_role: "identity" | "ratchet";
  peer_public_fp: string | null;
  send_chain_fp: string | null;
  recv_chain_fp: string | null;
  ns: string;
  nr: string;
  pn: string;
  skipped: SkippedKeyEntry[];
  skipped_capacity: number;
}

export interface SkippedKeyEntry {
  dh_public_fp: string;
  n: string;
  message_key_fp: string;
}

export interface StateDiff {
  from_snapshot_id: string;
  to_snapshot_id: string;
  connection_change: string;
  fields: Array<{ path: string; before: unknown; after: unknown }>;
  cache_added: Array<{ dh_public_fp: string; n: string; message_key_fp: string }>;
  cache_removed: Array<{ dh_public_fp: string; n: string; message_key_fp: string }>;
  cache_updated?: Array<{ path: string; before: unknown; after: unknown }>;
  cache_order_changed: boolean;
  before_count: number;
  after_count: number;
}

export interface PacketMetadata {
  packet_id: string;
  sandbox_id: string;
  created_action_id: string;
  sender: string;
  recipient: string;
  variant: "original" | "tampered";
  original_packet_id: string | null;
}

export interface PacketView {
  schema_version: number;
  metadata: PacketMetadata;
  header_fields: Array<{ name: string; value: unknown }>;
  missing_fields: string[];
  body: { type: string; ciphertext: ByteView; tag: ByteView };
  aad_sha256: string;
}

export interface ByteView {
  encoding: "base64";
  value: string;
  byte_length: number;
}

export interface ActionResult {
  schema_version: number;
  sandbox_id: string;
  action_id: string;
  action_type: string;
  status: "ok" | "rejected" | "error";
  error: { category: string; code: string } | null;
  state_effect: "committed_change" | "unchanged";
  revision_before: number;
  revision_after: number;
  packet_views: PacketView[];
  result: JsonObject | null;
  committed_before: string[];
  committed_after: string[];
  trace: TraceCollection;
}

export interface ParticipantView {
  name: string;
  identity_public_fp: string;
  contacts: Array<{ name: string; verified: boolean; public_key_fp: string }>;
  connections: StateSnapshot[];
}

export interface PacketSummary {
  packet_id: string;
  sender: string;
  recipient: string;
  status: string;
  held: boolean;
  variant: "original" | "tampered";
  original_packet_id: string | null;
  attempts: number;
  ever_delivered?: boolean;
}

export interface MessageView {
  packet_id: string;
  sender: string;
  recipient: string;
  text: string;
  direction?: "outgoing" | "incoming";
  status?: string;
}

export interface SessionView {
  schema_version: number;
  sandbox_id: string;
  revision: number;
  expires_at: number;
  participants: ParticipantView[];
  queue: PacketSummary[];
  packet_history: PacketSummary[];
  messages: MessageView[];
  message_count?: number;
  message_view_limit?: number;
  packet_count: number;
  max_queue: number;
  government_access_label: string;
  authorities?: { ca_public_fp: string; government_public_fp: string };
  recent_action_ids?: string[];
}

export interface Scenario {
  id: string;
  title: string;
  description: string;
}

export interface SessionCreation {
  session: SessionView;
  action: ActionResult;
  expires_in_seconds: number;
}

export interface PacketResponse {
  packet: PacketView;
  status: string;
  held: boolean;
  attempts: number;
  ever_delivered?: boolean;
}
