# Double Ratchet Chat · IT4010E

Repo của nhóm trên GitHub là [HoangMaizzz/DoubleRatchet-Lab](https://github.com/HoangMaizzz/DoubleRatchet-Lab). Các commit được tạo lúc triển khai và chạy thử, với cùng danh tính GitHub của chủ repo ở Author và Committer.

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

[slides.pdf](slides.pdf) chứa A1, A2, A3 để nhóm ghép phần thuyết trình. [A1](evidence/A1.md) là 33 câu hỏi trong tài liệu đã gửi và câu đáp được soạn trong lần làm có AI hỗ trợ này, kèm các kết quả thật. Các thao tác code và kiểm thử được thực hiện với AI. [A2](evidence/A2.md) giữ nguyên log thực nghiệm. [A3](evidence/A3.txt) lấy lịch sử Git thực tới v7.

Bản chat hai đầu cuối đạt 16/16 ca được gọi từ starter và 10/10 ca bổ sung trong venv. Government Access là một mục bắt buộc của đề và vẫn còn thiếu trong code. Hai test 05 và 16 chưa chạy. Hai lượt cuối A1 ghi lại điểm dừng này.

## File bài làm

- [messenger.py](project2/src/messenger.py)
- [Answers.pdf](Answers.pdf)
- [Members.txt](Members.txt)

Để chạy lại từ gốc repo sau khi chuẩn bị dependencies:

```powershell
python -m pip install -r project2/requirements.txt
python -B tools/run_tests.py
python -B tools/test_participants.py
python -B project2/src/question_6_code.py
```
