# Traceability matrix

Timezone: Asia/Ho_Chi_Minh (UTC+07:00). Historical prompt times are `Unknown` when saved material provides no reliable timestamp. Commit dates are read directly from Git. See [A3](A3.txt) for author, committer, dates and refs.

| Prompt ID | Prompt date/time | Task | Experiment ID | Experiment date/time | Result | Commit SHA | Commit date/time | Tag |
|---|---|---|---|---|---|---|---|---|
| historical-v0 | Unknown | Starter baseline, first selected test | starter-test-01 | 2026-12-22T02:24:12+07:00 | FAIL, exit 1: `generate_certificate` not implemented; raw traceback in `runs/starter.txt` | `856e410` | 2026-12-22T02:24:11+07:00 | ? |
| historical-v2 | Unknown | Confirm both initial DH chains | chain-agreement | 2026-12-22T02:24:21+07:00 | Both directional chain comparisons True | `0282d68` | 2026-12-22T02:24:20+07:00 | ? |
| historical-v3 | Unknown | First encrypted packet | send-first-packet | 2026-12-22T02:24:22+07:00 | Test 02 PASS; serialized packet output unavailable in saved evidence | `4958044` | 2026-12-22T02:24:22+07:00 | v2 |
| T10 | 2026-12-22T09:42:15.644+07:00 | Government Access and official regression | official-regression-v8 | 2026-12-22T09:46:25.043+07:00 | 18/18 PASS; tests 05 and 16 included | `64b3b93da378be4e84160230c76e55fa0e536a35` | 2026-12-22T09:46:40+07:00 | v8 |
| T10 | 2026-12-22T09:42:15.644+07:00 | Supplemental regression coverage | supplemental-regression-v9 | 2026-12-22T09:46:51.005+07:00 | 11/11 PASS | `15584d7f71bc6ba4f144d4115fd1454eb95c72e2` | 2026-12-22T09:46:52+07:00 | v9 |
| T10 | 2026-12-22T09:42:15.644+07:00 | Clean final official rerun | official-regression-final | 2026-12-22T09:54:01.377+07:00 | 18/18 PASS, exit 0 | `15584d7f71bc6ba4f144d4115fd1454eb95c72e2` | 2026-12-22T09:46:52+07:00 | v9 |
| T10 | 2026-12-22T09:42:15.644+07:00 | Clean final supplemental rerun | supplemental-regression-final | 2026-12-22T09:54:07.818+07:00 | 11/11 PASS, exit 0 | `15584d7f71bc6ba4f144d4115fd1454eb95c72e2` | 2026-12-22T09:46:52+07:00 | v9 |
| T10 | 2026-12-22T09:42:15.644+07:00 | Documentation closeout | v10 documentation commit | 2026-12-22T09:56:57+07:00 | A1?A3 and evidence closeout | `fcd20100ad294bd3bebd97f7c0e7d3fdffd69992` | 2026-12-22T09:56:57+07:00 | v10 |
| T11 | 2026-12-22T10:00:22.999+07:00 | Final GitHub synchronization | github-sync | 2026-12-22T10:00:28.255+07:00?10:01:41.444+07:00 | Main and tags v8?v10 verified; no new commit | `fcd20100ad294bd3bebd97f7c0e7d3fdffd69992` | 2026-12-22T09:56:57+07:00 | v10 |
| T12 | 2026-12-22T11:10:13.037+07:00 | Reconcile conversation, evidence and PDF appendices | presentation-rebuild-t12 | 2026-12-22T11:29:43.128+07:00?11:36:32.427+07:00 | PDF rebuilt to 159 pages; first 15 main pages retained; appendix pages normalized to 16:9; local only | ? | Not committed; source history unchanged | v10 retained |

T10 and T11 prompt timestamps come from the Codex session record. T12 prompt time also comes from that record. Run times and results come from saved logs. T11 synchronization evidence records no new commit. T12 changed documentation and generated PDFs locally; no code, commit or tag was changed. Raw commands and outputs are in `evidence/runs/`.
