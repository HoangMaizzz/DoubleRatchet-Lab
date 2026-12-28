# Five-minute classroom demonstration

Use synthetic messages only. The Observatory visualizes the actual lab MessengerClient. Open the production link in the project README, choose Free play, and reset if necessary.

| Time | Exact UI action | Observe | Concept |
| --- | --- | --- | --- |
| 0:00–0:45 | In Conversation check Auto deliver, type `Hello Bob` in Alice's message box, then press Enter. | Bob receives authenticated plaintext; a packet and recorded action appear. | First authenticated encryption and session establishment. |
| 0:45–1:20 | Open Packet inspector, choose the latest sandbox packet, and switch between Base64 and Hex. | DH public header, counters, IV, ciphertext and authentication tag. | AES-GCM protects the plaintext and authenticates the header. |
| 1:20–2:00 | Return to Conversation. Send two consecutive messages from Alice. Open Ratchet explorer and select Alice/Bob. | Message-key and chain fingerprints change without a new DH exchange. | Symmetric ratchet and one-time message keys. |
| 2:00–2:50 | Select S04 in Guided scenario and click Run scenario. Open Ratchet explorer, choose an event in Event timeline, and use Previous/Next. | Bob replies, a genuine DH step changes root/chain fingerprints, counters advance. | DH ratchet and root derivation. |
| 2:50–3:40 | Select S06 and Run scenario. Inspect timeline events for skipped-key storage and consumption; view cache slots in Ratchet explorer. | Packets authentically delivered 3 → 1 → 2; two skipped keys are stored then consumed. | Out-of-order delivery and bounded skipped-key cache. |
| 3:40–4:40 | Select S08 and Run scenario. Inspect Security lab and Event timeline; select the rejection and Candidate discarded events, then the successful retry. | Altered packet fails authentication, committed receiver state stays unchanged, original delivery succeeds. | AEAD integrity and transactional rollback. |
| 4:40–5:00 | In Event timeline use Play, Pause and Instant. | Event selection changes while the session revision stays fixed. | Playback reads recorded events; it does not repeat cryptographic operations. |

Optional: select S09 for replay rejection and S13 for Government Access. The latter is course-specific escrow and is not a standard Signal Double Ratchet requirement. S11 demonstrates the skip budget and eviction; it produces a larger trace, so run it once when needed.

## Local fallback

From the repository root in PowerShell run `.\demo-monitor\setup.ps1`, then `.\demo-monitor\run.ps1` in one terminal. In a second terminal run `npm --prefix demo-monitor/frontend ci` and `npm --prefix demo-monitor/frontend run dev`. Open `http://127.0.0.1:5173`. Reuse the sequence above. Local sessions are process-local and expire after one hour.

Hosted sessions also expire after one hour. Reset clears the current sandbox but does not extend its lifetime. The shared Free Redis service has limited storage, commands and bandwidth; use synthetic messages and avoid repeated stress runs.
