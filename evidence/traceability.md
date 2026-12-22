# Traceability matrix

Timezone: Asia/Ho_Chi_Minh (UTC+07:00). Historical prompt times are `Unknown` when saved material provides no reliable timestamp. Commit dates are read directly from Git. See [A3](A3.txt) for author, committer, dates and refs.

| Prompt ID | Prompt date/time | Task | Experiment ID | Experiment date/time | Result | Commit SHA | Commit date/time | Tag |
|---|---|---|---|---|---|---|---|---|
| historical-v0 | Unknown | Starter baseline, first selected test | starter-test-01 | 2026-12-22T02:24:12+07:00 | FAIL, exit 1: `generate_certificate` not implemented; raw traceback in `runs/starter.txt` | `856e410` | 2026-12-22T02:24:11+07:00 | — |
| historical-v2 | Unknown | Confirm both initial DH chains | chain-agreement | 2026-12-22T02:24:21+07:00 | Both directional chain comparisons True | `0282d68` | 2026-12-22T02:24:20+07:00 | — |
| historical-v3 | Unknown | First encrypted packet | send-first-packet | 2026-12-22T02:24:22+07:00 | Test 02 PASS; serialized packet output Original evidence unavailable | `4958044` | 2026-12-22T02:24:22+07:00 | v2 |
| task-completion-2026-12-22-01 | Unknown | Complete send/receive, Government Access and official regression | official-regression-v8 | 2026-12-22T09:46:25.043+07:00 | 18/18 PASS; tests 05 and 16 included | `64b3b93da378be4e84160230c76e55fa0e536a35` | 2026-12-22T09:46:40+07:00 | v8 |
| task-completion-2026-12-22-01 | Unknown | Supplemental regression coverage | supplemental-regression-v9 | 2026-12-22T09:46:51.005+07:00 | 11/11 PASS | `15584d7f71bc6ba4f144d4115fd1454eb95c72e2` | 2026-12-22T09:46:52+07:00 | v9 |
| task-completion-2026-12-22-01 | Unknown | Clean final official rerun | official-regression-final | 2026-12-22T09:54:01.377+07:00 | 18/18 PASS, exit 0 | `15584d7f71bc6ba4f144d4115fd1454eb95c72e2` | 2026-12-22T09:46:52+07:00 | v9 |
| task-completion-2026-12-22-01 | Unknown | Clean final supplemental rerun | supplemental-regression-final | 2026-12-22T09:54:07.818+07:00 | 11/11 PASS, exit 0 | `15584d7f71bc6ba4f144d4115fd1454eb95c72e2` | 2026-12-22T09:46:52+07:00 | v9 |

The current prompt timestamp is `Unknown`; the task attachment did not provide a trustworthy creation time. Historical experiment times above come from saved logs. The v8/v9 rows map current-session runs to implementation and test commits. Final clean run environments and SHA-256 values are recorded in A2 and `evidence/runs/`.
