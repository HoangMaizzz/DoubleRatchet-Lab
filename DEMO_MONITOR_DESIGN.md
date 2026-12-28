# Double Ratchet Observatory
## Interactive Protocol Monitor — Design Specification

**Status:** Proposed design, pending repository audit and implementation approval  
**Repository:** <https://github.com/HoangMaizzz/DoubleRatchet-Lab>  
**Design baseline:** `main` inspected on 2026-12-27; observed HEAD `7507985e669ba149a3e2707fcc4d5e0c042c4d9c`  
**Suggested destination in repository:** `docs/DEMO_MONITOR_DESIGN.md`

> Đây là đặc tả thiết kế, không phải báo cáo rằng demo đã được triển khai. Những quyết định về framework, API, session storage và deployment cần được kiểm định trong R01 trước khi thực thi.

---

## 1. Goal and scope

Xây dựng một web application tương tác phục vụ trình diễn, học tập và kiểm chứng implementation của Double Ratchet trong repository.

Demo kết hợp ứng dụng chat nhiều phía với monitor hiển thị từng bước xử lý thực tế: chứng chỉ, thiết lập phiên, dẫn xuất khóa, mã hóa có xác thực, truyền packet, giải mã, thay đổi ratchet state và xử lý tình huống lỗi.

### 1.1. Design principles

- **Real cryptography, real trace:** packet, ciphertext, authentication tag, key fingerprints, counters và kết quả xác thực phải được lấy từ engine thực tế, không được tạo giả bằng frontend.
- **Observe, not replace:** tái sử dụng `project2/src/messenger.py` và `lib.py`; không triển khai lại Double Ratchet bằng JavaScript để thay thế engine.
- **Separate protocol from playback:** thực hiện thao tác thật một lần, ghi trace có thứ tự, rồi phát lại bằng animation. Tua timeline không được gọi lại engine hoặc sửa state.
- **Transactional state:** thể hiện rõ trạng thái candidate và trạng thái đã commit; chỉ commit sau khi nhận và xác thực thành công theo code gốc.
- **Educational sandbox:** chỉ sử dụng user, key và packet được tạo trong phiên demo. Không tuyên bố đây là hệ thống nhắn tin production hoặc Signal hoàn chỉnh.
- **Preserve submitted project:** không sửa starter primitives, official tests hoặc evidence lịch sử. Nếu cần sửa engine để thêm hook, chỉ bổ sung instrumentation opt-in tối thiểu, giữ semantics và kiểm thử hồi quy.
- **Deployment-ready:** có chế độ chạy local ổn định và một phương án public deployment trên GitHub Pages hoặc Vercel được kiểm định trước khi chọn.

### 1.2. Out of scope

- Tái tạo đầy đủ Signal, X3DH hoặc các tính năng không có trong lab.
- Chat thực giữa người dùng ở nhiều thiết bị, authentication production, lưu trữ tin nhắn cá nhân hoặc giám sát hệ thống ngoài lab.
- Triển khai chức năng truy cập ngoài bài lab hoặc cung cấp giao diện giải mã dữ liệu của người khác.
- Thay đổi các primitive/algorithm nhằm làm demo trông đẹp hơn.
- Tự động public, push, merge hay tạo dịch vụ tính phí khi chưa được người dùng phê duyệt.

---

## 2. Repository findings and traceability

Đã đọc source của `main` bằng GitHub connector. Trước khi thực thi, Codex phải xác minh lại branch, commit, blob hash và nội dung source trong workspace.

| Source | Responsibility |
|---|---|
| [project2/src/messenger.py](https://github.com/HoangMaizzz/DoubleRatchet-Lab/blob/main/project2/src/messenger.py) | `MessengerClient`, certificates, per-contact sessions, send/receive, ratchets, cache, validation |
| [project2/src/lib.py](https://github.com/HoangMaizzz/DoubleRatchet-Lab/blob/main/project2/src/lib.py) | ECC P-384/ECDH, ECDSA, HMAC-SHA256, HKDF, AES-GCM, IVs |
| [project2/tests/test_messenger.py](https://github.com/HoangMaizzz/DoubleRatchet-Lab/blob/main/project2/tests/test_messenger.py) | Official tests 01–18, bao gồm Government Access và bonus out-of-order |
| [tools/test_participants.py](https://github.com/HoangMaizzz/DoubleRatchet-Lab/blob/main/tools/test_participants.py) | Supplemental technical scenarios |
| [tools/run_tests.py](https://github.com/HoangMaizzz/DoubleRatchet-Lab/blob/main/tools/run_tests.py) | Official runner |
| [evidence/traceability.md](https://github.com/HoangMaizzz/DoubleRatchet-Lab/blob/main/evidence/traceability.md) | Historical evidence and implementation lineage |
| [README.md](https://github.com/HoangMaizzz/DoubleRatchet-Lab/blob/main/README.md) | Run instructions and limitations |

Historical evidence: 18/18 official tests (16 required + 2 bonus) và 11/11 supplemental tests passed. Đây là kết quả ghi trong repository, **chưa được rerun cho demo**. Acceptance phải thực hiện verification mới.

Key facts đã xác minh từ source:
- `generate_eg()` thực tế gọi ECC P-384, dù tên/helper comment có nhắc ElGamal.
- `_advance_chain()` dùng hai phép dẫn xuất HMAC-SHA256 với domain labels riêng cho Message Key và Next Chain Key.
- `_advance_root()` lấy ECDH shared secret rồi gọi HKDF để sinh root key và chain key.
- AES-GCM trả về tuple `(ciphertext, tag)`; header được đưa vào authenticated data dưới dạng `str(header)`.
- `MessengerClient.MAX_SKIPPED = 32` tại baseline đã đọc; xác minh lại ở R01.
- Cache key ID là `(peer DH public key, message number)`, không phải chỉ message number.
- Receiver sử dụng candidate state và bản sao cache, rồi mới gán vào `conns[name]` khi decrypt/verify thành công.
- Government Access envelope chứa message key được mã hóa; government helper trong test có thể phục hồi key và plaintext. Đây là yêu cầu riêng của lab.

---

## 3. Target experience

### 3.1. Main dashboard

Desktop-first, presentation-friendly 16:9, dark technical interface, responsive desktop/tablet; không lạm dụng decorative content.

```text
┌────────────────── Double Ratchet Observatory ────────────────────────┐
│ Scenario | Reset | Play/Pause | Step | Speed | Presentation Mode       │
├──────────────────┬─────────────────────────┬─────────────────────────┤
│ ALICE            │ NETWORK INSPECTOR       │ BOB                     │
│ Chat history     │ Packet queue            │ Chat history            │
│ Input + Send     │ Header / Ciphertext/Tag │ Input + Send            │
│ Verified contact │ Deliver/Hold/Drop       │ Verified contact        │
│ Ratchet state    │ Reorder/Tamper/Replay   │ Ratchet state           │
├──────────────────┴─────────────────────────┴─────────────────────────┤
│ ROOT / DH RATCHET | SYMMETRIC CHAIN | EVENT TIMELINE | STATE DIFF       │
│ Active step, real inputs/outputs, verification result, source function │
└──────────────────────────────────────────────────────────────────────┘
```

Suggested colors: Alice blue; Bob emerald; DH/root purple; Message Key amber; warning red/orange; confirmed state green. Kết quả không chỉ dựa vào màu: có text/icon/status labels.

### 3.2. Navigation

1. **Conversation:** giao diện chat, network queue, trạng thái nhanh.
2. **Ratchet Explorer:** sơ đồ root, sending chain, receiving chain, DH transitions.
3. **Packet Inspector:** header, IV, ciphertext, tag, packet history.
4. **Security Lab:** certificate, tamper, replay, delayed delivery, isolation, Government Access.
5. **Event Timeline:** trace, state before/after, source references, replay playback.

Có thể triển khai bằng tabs/panels trong một app thay vì nhiều route phức tạp.

### 3.3. Interaction modes

- **Free Play:** Alice và Bob gửi nội dung tùy ý trong giới hạn kích thước; deliver tự động hoặc thủ công; replay/tamper/hold/reorder packet.
- **Guided Scenarios:** reset sandbox và chạy từng kịch bản xác định trước.
- **Presentation Mode:** phóng to sơ đồ, ẩn panel chi tiết phụ, dễ thao tác trên màn hình chiếu.
- **Auto / Step / Instant:** phát trace theo tốc độ; next/previous chỉ điều khiển playback.
- Khi reset, dựng lại CA/government/client/session mới, xóa queue và trace của sandbox đó.

---

## 4. Core modules

### 4.1. Certificate and Session Initialization

- CA tạo ECDSA key pair; demo clients tạo identity key pairs bởi `generate_certificate()`.
- CA ký certificate, mỗi client gọi `receive_certificate()` để verify và lưu contact public key.
- Minh họa `_start_session()` khi gửi/nhận tin đầu: initial root từ certified identities; sender tạo ratchet pair mới và sending chain.
- Certificate tampering scenario phải gọi kiểm tra thật và chỉ hiển thị kết quả thật.
- Hiển thị public-key fingerprints, verification result, nhóm key và source function; không đưa CA/government private keys ra client.

### 4.2. Interactive Chat and Session Inspector

- Hai phía Alice/Bob trên cùng một sandbox; mở rộng Claire/Dave cho scenario multi-party.
- Dùng `MessengerClient.conns` theo từng peer, không gộp state toàn cục.
- Chat phía gửi trạng thái queued/sent; chat phía nhận chỉ hiện plaintext sau receive success.
- Cho phép inspect state trước/sau từng event hoặc action.

| Internal field | Monitor view |
|---|---|
| `root` | Root Key fingerprint |
| `local` | Local DH public fingerprint; private key giữ trong engine |
| `peer` | Peer DH public fingerprint (hoặc unset) |
| `send_chain` | Sending Chain Key fingerprint hoặc unset |
| `recv_chain` | Receiving Chain Key fingerprint hoặc unset |
| `ns`, `nr`, `pn` | Counters đúng semantics của source |
| `skipped` | Cache entries theo DH fingerprint + n, count / MAX_SKIPPED |

Key IDs có thể dùng hash fingerprint ngắn đủ phân biệt trong UI. Không gửi secret/private key/root/chain/message key raw lên frontend hoặc vào log public. Raw packet ciphertext, tag, public key, IV được inspect dưới dạng hex/base64 có giới hạn.

### 4.3. Symmetric-Key Ratchet Explorer

```mermaid
flowchart LR
    CK0["CK 0"] --> H0["HMAC"]
    H0 --> MK0["MK 0"]
    H0 --> CK1["CK 1"]
    CK1 --> H1["HMAC"]
    H1 --> MK1["MK 1"]
    H1 --> CK2["CK 2"]
    MK0 --> M0["AES-GCM: Message 1"]
    MK1 --> M1["AES-GCM: Message 2"]
```

- Khi gửi/nhận cùng chain, show `_advance_chain()`: old CK → MK, next CK.
- Thể hiện riêng sending và receiving chain; ánh xạ đúng chiều Alice→Bob và Bob→Alice.
- So sánh hai lần gửi cùng plaintext: Message Key fingerprint, IV và ciphertext khác nhau; plaintext nhận khớp.
- Đánh dấu MK đã dùng, hoặc temporarily cached nếu skip. Không khẳng định xóa vật lý khóa khỏi bộ nhớ Python.
- Không khẳng định mọi root key hoặc chain key tại hai endpoint luôn bằng nhau trong mọi thời điểm; chỉ so khớp key fingerprints tại bước tương ứng.

### 4.4. Diffie–Hellman Ratchet Explorer

```mermaid
sequenceDiagram
    participant A as Alice
    participant N as Network
    participant B as Bob
    A->>N: Packet with Alice DH public key
    N->>B: Deliver packet
    B->>B: Verify header shape, candidate state
    B->>B: Detect new peer DH public key
    B->>B: Buffer prior-chain skips (pn)
    B->>B: ECDH + HKDF → receiving chain
    B->>B: Generate new local DH key pair
    B->>B: ECDH + HKDF → sending chain
    B->>B: Derive receive Message Key, authenticate
    B->>B: Commit only on success
    B->>N: Reply using new local DH public key
    N->>A: Deliver reply
    A->>A: Detect new peer DH key and ratchet
```

- Từ `_receive_ratchet()`: update `pn = ns`, reset `ns/nr`, update peer key, derive receiving chain bằng local private cũ, generate local pair mới, derive sending chain.
- Root update 1 và 2 phải là hai event riêng nếu thực thi như baseline.
- Trace cho candidate transitions phải được đánh dấu pending/provisional.
- Cache hit có thể giải mã packet cũ mà không chạy ratchet mới; UI phải thể hiện đúng branch thực tế.

### 4.5. Encryption and Decryption Inspector

**Send path:** get/start session → chain advance → construct header → Government Access envelope → AES-GCM plaintext encryption with authenticated header → commit sending chain/counter → enqueue packet.

**Receive path:** validate header → tentative session/copy → lookup skipped key / handle new DH / buffer skipped keys → derive Message Key → AES-GCM decrypt-and-verify → commit state on success; otherwise return failure and retain previous committed state.

Actual packet structure:

```text
(
  {
    dh: bytes,
    n: int,
    pn: int,
    receiver_iv: bytes,
    v_gov: bytes,
    c_gov: (bytes, bytes),
    iv_gov: bytes
  },
  (ciphertext: bytes, tag: bytes)
)
```

- Show header field meanings, byte lengths and encodings, ciphertext, authentication tag.
- Preserve exact tuple/bytes types and header insertion order in the Python engine; do not rebuild authenticated data from arbitrary JSON formatting.
- Display packet metadata separately from protocol payload (e.g. packet ID, sender, recipient, delivery status).
- On error, display rejected stage and safe normalized reason; no raw exception stack or secret-bearing internal state in public mode.

### 4.6. Network Simulator

Queue packets without invoking the receiver until delivery. Each original packet remains immutable; a tampered clone is a distinct attempt.

| Control | Behavior |
|---|---|
| Send / Enqueue | Call real sender, save actual packet |
| Deliver | Call real receiver and capture result |
| Auto deliver | Combine enqueue and delivery as two actions/events |
| Hold / Drop | Manipulate queue, not cryptographic state |
| Reorder | Deliver selected packets in user-chosen order |
| Tamper | Modify selected demo packet copy (header/ciphertext/tag) |
| Retry original | Deliver immutable original after failed attempt |
| Replay | Redeliver an already-delivered packet to test real rejection |

Bound queue, trace, message size, scenario length and total work to protect host and public demo availability. Never accept arbitrary external packets, file uploads, keys or executable payloads.

### 4.7. Government Access (Lab Only)

- Show public government key, sender ephemeral public key `v_gov`, `c_gov`, and `iv_gov`.
- Demonstrate actual lab workflow based on the test helper using ephemeral sandbox government key and selected packet.
- Show recovered Message Key fingerprint and recovered demo plaintext, and match with the original plaintext.
- Keep the government private key server-side. No input for real external private keys or external intercepted messages.
- Label prominently: **Lab key escrow / not standard Signal Double Ratchet / not suitable for production secure messaging.**

### 4.8. Trace playback and comparison

- Ordered event timeline with stage, actor, contact/session, action ID, packet ID, function/source reference and result.
- Show input/output fingerprints, public data, counters and state delta where semantically relevant.
- Event selection highlights related diagram nodes and fields.
- Snapshot views: committed before, provisional/candidate, committed after, unchanged after failure.
- Trace can be exported in a sanitized form only (no raw secrets; demo plaintext should be omitted by default or clearly controlled).

---

## 5. Proposed event schema (conceptual, not final API)

```json
{
  "schema_version": 1,
  "seq": 12,
  "session_id": "demo-session",
  "action_id": "action-04",
  "packet_id": "packet-02",
  "actor": "bob",
  "contact": "alice",
  "type": "CHAIN_ADVANCED",
  "stage": "receive",
  "source": "MessengerClient._advance_chain",
  "visibility": "provisional",
  "status": "ok",
  "before": {"nr": 0, "recv_chain_fp": "fingerprint-a"},
  "after": {"nr": 1, "recv_chain_fp": "fingerprint-b"},
  "details": {"message_key_fp": "fingerprint-c"}
}
```

Values above are schema examples only, never use them as fake runtime data.

| Event family | Source/meaning |
|---|---|
| CERTIFICATE_GENERATED / VERIFIED / REJECTED | certificate functions and CA sandbox |
| SESSION_INITIALIZED | `_start_session` |
| ROOT_KEY_UPDATED | `_advance_root` |
| DH_KEY_GENERATED / DH_RATCHET_EXECUTED | key generation / `_receive_ratchet` |
| MESSAGE_KEY_DERIVED / CHAIN_ADVANCED | `_advance_chain` |
| HEADER_BUILT / GOVERNMENT_ENVELOPE_CREATED | send protocol path |
| MESSAGE_ENCRYPTED | actual AES-GCM result |
| PACKET_ENQUEUED / HELD / DROPPED / DELIVERED / REPLAYED / TAMPERED | monitor transport; separate from crypto engine |
| HEADER_VALIDATION_PASSED / REJECTED | header validation |
| SKIPPED_KEY_STORED / CONSUMED / EVICTED | `_buffer_skipped` and cache operations |
| MESSAGE_AUTHENTICATED / DECRYPTED | actual decrypt-and-verify success |
| AUTHENTICATION_FAILED / RECEIVE_REJECTED | actual failure; distinguish malformed header/counter from invalid tag where observable |
| STATE_COMMITTED / CANDIDATE_DISCARDED | state transition or rollback outcome |
| GOVERNMENT_DECRYPTED | lab-only fixture operation |

Instrumentation must be isolated and per sandbox/action, deterministic in event ordering (crypto randomness is not deterministic), non-intrusive, and not alter behavior or RNG calls. Global monkey patches are risky in concurrent deployments; if considered, prove strict isolation or reject. Never fabricate events by inferring that a branch executed merely because a high-level action was requested.

Suggested execution boundary: Demo Controller validates an action, invokes real engine, captures trace and resulting public state, returns a bounded action result. Frontend stores sanitized trace for local playback. R01 must finalize schema and integration strategy.

---

## 6. Guided scenarios and acceptance criteria

| ID | Scenario | Required observation | Relevant tests |
|---|---|---|---|
| S01 | Certificate exchange | CA signature verification; valid contact saved; tampered certificate rejected | official 01, 06 |
| S02 | First message | Session initialization; actual packet; receiver decrypts expected text | official 02, 03 |
| S03 | Same plaintext twice | Different MK fingerprints, IVs, ciphertexts; both messages decrypt | `test_equal_plaintext_advances_message_key` |
| S04 | Bidirectional/DH Ratchet | DH public key changes; receive root updates; new chains and counters | official 04, 10; `test_locker_timeline` |
| S05 | Stream without response | Symmetric chain advances while sender DH stays unchanged | official 09 |
| S06 | Out-of-order 3 → 1 → 2 | Receiver accepts 3; caches keys for 1,2; consumes on late delivery | official 17; `test_delivery_312` |
| S07 | Late message across DH boundary | Old-chain packet can use cached key after new-chain packet | official 18; `test_late_across_ratchet` |
| S08 | Tampering & retry | Invalid header/ciphertext/tag rejected; committed state unchanged; original accepted | `test_authentication_before_state_update`, `test_bad_packet_at_ratchet_boundary` |
| S09 | Replay | Original packet accepted once; replay rejected; committed receiver state unchanged | official 07 |
| S10 | Bad tag on cached key | Failed late packet does not consume committed cached key; valid retry succeeds | `test_late_key_survives_bad_tag` |
| S11 | Skip budget/cache capacity | Excessive gap rejected; bounded 32-entry cache and eviction behavior according to source | `test_skip_budget_and_retry`, `test_cache_capacity` |
| S12 | Wrong recipient and isolation | Packet to wrong recipient rejected; Alice↔Bob and Alice↔Claire states independent | official 08, 12–15; `test_same_ready_separate_contact_contexts` |
| S13 | Government Access | Actual escrow envelope recovered by sandbox government; expected plaintext | official 05, 16; `test_government_envelope_decrypts_message_key` |

### 6.1. Five-message trace (AABAB)

The supplemental test `test_locker_timeline` expects the following packet counters for its ordered conversation. Use it as a reference acceptance case, not as fake UI data.

| Step | Sender | Receiver | n | pn |
|---:|---|---|---:|---:|
| 1 | Alice | Bob | 0 | 0 |
| 2 | Alice | Bob | 1 | 0 |
| 3 | Bob | Alice | 0 | 0 |
| 4 | Alice | Bob | 0 | 2 |
| 5 | Bob | Alice | 0 | 1 |

### 6.2. Out-of-order 3 → 1 → 2

Fresh session, Alice generates three packets (n = 0, 1, 2) and Bob receives in order 3,1,2. Expected **committed** Bob state after each successful action:
- Deliver packet 3: `nr = 3`, two skipped keys.
- Deliver packet 1: `nr = 3`, one skipped key.
- Deliver packet 2: `nr = 3`, zero skipped keys.
- Replay packet 1: rejected, no committed-state mutation.

---

## 7. Proposed architecture

```mermaid
flowchart TD
    Browser["React / TypeScript Monitor"]
    API["Python HTTP API (proposed FastAPI)"]
    Controller["Demo Controller"]
    Queue["Sandbox Network Queue"]
    Session["Session State Boundary"]
    Trace["Structured Trace Collector"]
    Alice["Alice MessengerClient"]
    Bob["Bob MessengerClient"]
    CA["Sandbox CA / Government"]
    Core["Existing messenger.py"]
    Lib["Existing lib.py"]
    Browser <-->|Actions / sanitized results| API
    API --> Controller
    Controller --> Session
    Controller --> Queue
    Controller --> Alice
    Controller --> Bob
    Controller --> CA
    Alice --> Core
    Bob --> Core
    Core --> Lib
    CA --> Lib
    Core -.-> Trace
    Queue -.-> Trace
    Trace --> API
```

### 7.1. Suggested stack

| Layer | Proposal |
|---|---|
| Frontend | React + TypeScript + Vite |
| Styling | Tailwind CSS or an equally maintainable small UI system |
| Diagrams | SVG and/or React Flow |
| Animation | Motion or CSS; accessible reduced-motion mode |
| Backend | Python, FastAPI (pending audit) |
| Crypto | Existing MessengerClient + PyCryptodome pinned by lab |
| Transport | HTTP action/result first; WebSocket optional if justified |
| Tests | Existing unittest runners + backend/API tests + frontend tests + browser E2E |
| Build/deploy | GitHub Actions for CI, Vercel preferred candidate for full-stack public preview |

Do not introduce packages without a reason. R01 must check existing repo and selected runtime versions before finalizing dependencies.

### 7.2. Proposed repository layout

```text
DoubleRatchet-Lab/
├── project2/
│   ├── src/
│   │   ├── messenger.py
│   │   └── lib.py
│   └── tests/
├── tools/
├── evidence/
├── docs/
│   └── DEMO_MONITOR_DESIGN.md
└── demo-monitor/
    ├── backend/
    ├── frontend/
    ├── tests/
    ├── docs/
    └── README.md
```

Keep submission materials and historical evidence unchanged. R01 must account for platform-specific build root and access to the canonical engine source to avoid duplicating crypto code.

### 7.3. Proposed HTTP actions (contract to design in R01/R02)

- Create/reset isolated demo session
- Fetch sanitized state and queue
- Send/enqueue a message with validated sender/recipient
- Deliver/hold/drop/reorder/replay/tamper an existing sandbox packet
- Execute a guided scenario (bounded)
- Perform lab-only government decryption of a selected sandbox packet
- Return action result, event sequence and state snapshot/diff

A UI that cannot execute an action must disable it or provide a clearly labeled error. Never present mock output as engine output.

---

## 8. Deployment decision: GitHub or Vercel

User preference: deploy using GitHub or Vercel. Use GitHub for source control and CI regardless. **Prefer Vercel for the complete interactive web demo only if R01 verifies the Python engine and multi-request state mechanism.**

### Options

| Option | Use case | Constraint |
|---|---|---|
| GitHub Pages | Static frontend or documentation/trace replay artifact | Static hosting; no persistent server-side Python engine. A separate compatible backend would still be needed for live crypto execution. Do not label replay-only version as live engine. |
| Vercel full-stack | Preferred candidate for actual interactive demo | Python ASGI/WSGI runtime exists; validate packaging of PyCryptodome and engine imports, supported project layout, function duration/size, costs and session isolation. |
| Local full engine | Stable development/demo fallback | Not a public deployment; ensure same protocol logic and UI work locally. |

**Session persistence:** do not rely on a mutable global dictionary across independent serverless invocations. R01 must propose and justify a deployment-compatible session boundary, e.g. bounded server-side session store with TTL and atomic revision checks, or another vetted mechanism with integrity, confidentiality, expiration and size limits. Avoid exposing raw keys or using unsafe deserialization of client-controlled state. Do not require a paid external service without approval.

Vercel WebSockets are supported under documented conditions, but connections have lifetime limits; reconnects and instance changes must not silently lose state. Prefer simple HTTP action results plus frontend playback unless a real need for streaming is demonstrated.

**Public demo requirements:** synthetic inputs/keys only, per-session isolation, TTL/reset, bounded request/queue/trace size, request validation and rate limits, no secret logs or raw private key in API responses; no persistent user conversation collection; use environment secrets through platform configuration, never git.

**Deployment gate:** prove runtime and dependency compatibility (including actual encrypt/decrypt across requests), isolation and reset, production build, scenario smoke test and deployed URL verification before claiming deployment successful. No cloud deployment, connection of accounts, costs or changes to production without explicit user approval.

Official references checked during design:
- [GitHub Pages — what is GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages)
- [Vercel Functions runtimes](https://vercel.com/docs/functions/runtimes)
- [Vercel Functions limits](https://vercel.com/docs/functions/limitations)
- [Vercel WebSockets](https://vercel.com/docs/functions/websockets)

---

## 9. Work packages and gates

Follow an iterative **Reasoning → Executing → Verification → Review** workflow. The human coordinator reviews each Codex response and issues the next prompt. Do not automatically move past the active task.

| WP | Work package | Exit criteria |
|---|---|---|
| WP0 | R01 repository / architecture / deployment audit | Actual baseline, constraints, trace options, deployment decision, milestones and risks |
| WP1 | Core integration, session controller, real trace contract | Real engine integration, per-session state, sanitized event truthfulness and unit tests |
| WP2 | Basic interactive chat and packet inspector | Real send/receive with both actors, manual/auto delivery, authentic packet view |
| WP3 | Ratchet explorer, timeline, state diffs | Accurate symmetric/DH diagrams, step playback and candidate/committed distinctions |
| WP4 | Network and security scenarios | Delay/reorder/tamper/replay/rollback, out-of-order cache, cert and Government Access |
| WP5 | Multi-contact and presentation polish | Session isolation, usable desktop and projector layouts, accessible controls |
| WP6 | End-to-end verification and deploy candidate | Original test suites pass, monitor tests/build pass, deployment compatibility and security checks |
| WP7 | Approved deployment and closeout | Verified public URL, smoke tests, documentation and clean Git history |

### Per-task working rules

- Every prompt names a Task ID and task type. **Reasoning** means investigate, analyze, compare and create a decision-ready plan; **Executing** means perform only the approved implementation and checks.
- State what is allowed and prohibited. A reasoning task may inspect read-only state and run harmless diagnostics if explicitly allowed, but must not edit implementation, commit, push, deploy or install services.
- Before changing files: inspect AGENTS.md, working tree, branch, revision, task prerequisites, existing changes and dependencies.
- Use a dedicated feature branch only after permission. Preserve user changes, never force-push or auto-merge.
- Before executing: approved scope, acceptance criteria, target files, test plan and rollback plan.
- Record actual commands and results, not invented evidence. Mark not run/skipped/blocked checks precisely.
- Stop on unexpected source divergence, unresolved licensing/permissions, secrets exposure, deployment costs, or unrelated failing baseline. Explain what is needed to proceed.

---

## 10. Global Definition of Done

- [ ] User can send actual messages from Alice and Bob and observe authenticated encryption/decryption.
- [ ] Actual protocol events are shown for initialization, certificates, symmetric/DH ratchets and send/receive.
- [ ] State Inspector shows correct counters, key fingerprints and before/after differences.
- [ ] Packet Inspector displays the actual header/ciphertext/tag in supported encodings.
- [ ] Network actions support hold, deliver, reorder, tamper, replay and original retry.
- [ ] Required guided scenarios have meaningful observable outputs and automated acceptance coverage.
- [ ] Failed receive does not mutate committed state, including skipped-key cache.
- [ ] Playback does not re-execute cryptography or change state.
- [ ] No raw private/root/chain/message keys are exposed to public UI/logs; synthetic-only mode is explicit.
- [ ] Existing original test suites pass from a documented environment, or any pre-existing failure is disclosed and resolved before public release.
- [ ] Backend/frontend unit and end-to-end tests pass; frontend build verified.
- [ ] Local runbook documents setup and reset.
- [ ] Public deployment candidate matches agreed GitHub/Vercel constraints; verified live URL only after explicit approval.

## 11. Project manager handoff

Next task: **R01 — Reasoning: repository, integration and deployment audit.**

R01 must verify the actual workspace/revision, clarify constraints for tracing and source preservation, select an architecture that works for local and hosted demo, propose a safe session boundary, define executable milestones with acceptance tests, and report blockers. It must not begin implementation.

The coordinator will review R01 output and issue the next scoped prompt, either a refinement reasoning task or an explicitly authorized executing task.
