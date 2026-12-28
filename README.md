# Double Ratchet Chat · IT4010E

Repo của nhóm trên GitHub là [HoangMaizzz/DoubleRatchet-Lab](https://github.com/HoangMaizzz/DoubleRatchet-Lab). Git log giữ riêng author và committer thực tế của từng commit; phần phân chia công việc theo cá nhân không được lưu trong evidence.

| Tag | Điểm đã kiểm tra |
|---|---|
| v0 | Starter nguyên trạng và traceback đầu tiên |
| v1 | Tạo và xác minh chứng chỉ |
| v2 | Helper chuỗi, khởi tạo và khóa khớp hai chiều |
| v3 | Gửi nhận đúng thứ tự và trace năm tin |
| v4 | Quan sát khóa tin, gói lỗi ở biên DH và tách phiên |
| v5 | 14 ca được chọn cho phiên bản nhận đúng thứ tự |
| v6 | Nhận tin đến muộn và cache có giới hạn |
| v7 | Kết quả venv riêng, Answers.pdf và Members.txt |
| v8 | Government Access trong phạm vi lab; toàn bộ official tests 01–18 đạt |
| v9 | 11 supplemental regressions đạt |
| v10 | Bổ sung A1–A3, traceability và phụ lục PDF sau khi hoàn thiện |

[slides.pdf](slides.pdf) chứa các phụ lục A1–A3 đã sắp xếp lại. [Double-Ratchet-Chat-Presentation-Final.pdf](Double-Ratchet-Chat-Presentation-Final.pdf) là bản trình bày hoàn chỉnh có 15 trang nội dung chính và các appendix đã đồng bộ. [A1](evidence/A1.md) giữ nội dung trao đổi cũ và ghi riêng các bổ sung đã đối chiếu log. [A2](evidence/A2.md) giữ kết quả cũ cùng log mới có thời gian, lệnh, môi trường, HEAD và SHA-256. [A3](evidence/A3.txt) trích Git history thực; [traceability](evidence/traceability.md) nối prompt, experiment, commit và tag.

**Trạng thái hiện tại:** gửi/nhận Double Ratchet, xác thực header/ciphertext, cache 32 khóa bỏ qua và Government Access theo primitive cùng fixture của lab đã triển khai. Official tests đạt **16/16 required** và **2/2 bonus**. Supplemental tests đạt **11/11**. Log chi tiết: [official final](evidence/runs/official-regression-final.txt), [supplemental final](evidence/runs/supplemental-regression-final.txt). Government Access chỉ tạo envelope cho khóa tin và không thêm chức năng thu thập hoặc truy cập ngoài bài lab.


## Thành viên và ghi nhận đóng góp

- Mai Vũ Hoàng — 202416695
- Nguyễn Gia Minh — 202400111

Đây là sản phẩm nhóm. Evidence hiện có ghi lại các thay đổi code, test và tài liệu theo commit, nhưng không phân chia ownership từng workstream giữa hai thành viên; README không gán phần việc cá nhân khi không có nguồn xác minh.
## File bài làm

- [messenger.py](project2/src/messenger.py)
- [Answers.pdf](Answers.pdf)
- [Members.txt](Members.txt)

Để chạy lại từ gốc repo sau khi chuẩn bị dependencies:

```powershell
python -m pip install -r project2/requirements.txt
python -B tools/run_tests.py                 # official 01–18
python -B tools/test_participants.py         # supplemental regressions
python -B project2/src/question_6_code.py    # supplied signature benchmark
```

Runner official áp timeout 10 giây mỗi ca và bao gồm cả test 05, 16. Môi trường xác minh v8/v9 trong log là Python 3.14.5, PyCryptodome 3.20.0 và timeout_decorator 0.5.0.

## Giới hạn

- Government Access là mô phỏng bài tập: bên giữ khóa chính phủ giải mã được message key của mỗi packet. Đây không phải thiết kế nhắn tin an toàn ngoài đời.
- A1 lịch sử được giữ nguyên. Hai phần không có bằng chứng gốc được đánh dấu rõ: Python version ở lần starter đầu và bản dump packet đầu tiên. Log lưu chỉ ghi test output, không in header/ciphertext của packet.
- `project2/src/lib.py`, official tests, benchmark và starter code được giữ nguyên so với tag v0.

## Double Ratchet Observatory

Ứng dụng minh họa trực quan sử dụng chính `MessengerClient` của bài lab để quan sát quá trình xác thực, gửi và nhận tin nhắn, Double Ratchet và các thay đổi trạng thái.

- Quan sát gói tin, ciphertext, authentication tag, bộ đếm, dấu vân tay khóa và timeline sự kiện.
- Điều khiển chuyển phát gói tin, thử nghiệm tamper, replay, retry và 14 kịch bản có hướng dẫn cùng chế độ Free Play.
- Chạy FastAPI và React/Vite trên máy cá nhân; bản demo hosted dùng Redis REST mã hóa phiên.

Từ gốc repo trên Windows, chạy `.\demo-monitor\setup.ps1`, sau đó `.\demo-monitor\run.ps1`. Trong terminal thứ hai, chạy `npm --prefix demo-monitor/frontend ci` và `npm --prefix demo-monitor/frontend run dev`. Mở [http://127.0.0.1:5173](http://127.0.0.1:5173). Xem [hướng dẫn Observatory](demo-monitor/README.md), [thiết kế](DEMO_MONITOR_DESIGN.md) và [hướng dẫn triển khai Preview](demo-monitor/docs/deployment.md).

Đây là công cụ giảng dạy dùng dữ liệu giả lập. Government Access là cơ chế escrow riêng của bài lab. Ứng dụng chỉ dùng cho mục đích học tập, không dùng để gửi tin nhắn thật.

QA01 đã xác minh bản chạy cục bộ và CI của GitHub đã đạt toàn bộ kiểm tra trên Python 3.12, Python 3.14, frontend và Chromium. Theo dõi [pull request và kết quả CI](https://github.com/HoangMaizzz/DoubleRatchet-Lab/pull/1). Bản demo công khai: [https://double-ratchet-observatory.vercel.app](https://double-ratchet-observatory.vercel.app). Xem [kịch bản trình diễn 5 phút](demo-monitor/docs/live-demo.md). Phiên hết hạn sau một giờ, giới hạn 20 sandbox mới mỗi giờ dùng chung với Preview và 200 thao tác mỗi sandbox; dịch vụ miễn phí có hạn mức sử dụng.
