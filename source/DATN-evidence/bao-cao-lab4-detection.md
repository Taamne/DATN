# BÁO CÁO BÀI THỰC HÀNH
## Phát hiện Email Forwarding độc hại (Email Forwarding Detection)

Sinh viên thực hiện: ..........................
Mã người thực hành: ..........................
Lớp: ..........................
Giảng viên hướng dẫn: ..........................

---

## MỤC LỤC

1. [Giới thiệu chung về bài thực hành](#1-giới-thiệu-chung-về-bài-thực-hành)
2. [Nội dung và hướng dẫn bài thực hành](#2-nội-dung-và-hướng-dẫn-bài-thực-hành)
3. [Phân tích yêu cầu bài thực hành](#3-phân-tích-yêu-cầu-bài-thực-hành)
4. [Thiết kế bài thực hành](#4-thiết-kế-bài-thực-hành)
5. [Cài đặt và cấu hình các máy ảo](#5-cài-đặt-và-cấu-hình-các-máy-ảo)
6. [Tích hợp và triển khai](#6-tích-hợp-và-triển-khai)
7. [Thử nghiệm và đánh giá](#7-thử-nghiệm-và-đánh-giá)
8. [Tài liệu tham khảo](#tài-liệu-tham-khảo)

---

## DANH MỤC CÁC HÌNH VẼ

- Hình 1. Cấu hình labtainer (start.config: LAB_NET và 3 container)
- Hình 2. File results.config (3 Result Tag chấm điểm tự động)
- Hình 3. Dockerfiles của 3 container (base image + packages)
- Hình 4. Kiểm tra image lab trên Docker Hub (namespace taamne)
- Hình 5. File imodule_web-detk-email-forwarding.tar trên GitHub
- Hình 6. Tải lab bằng imodule và khởi chạy bằng labtainer
- Hình 7. Threat emulator mô phỏng chiếm mailbox (simulate_breach.sh)
- Hình 8. Thu thập log và chạy detect.py --diff (phát hiện 1 rule lạ)
- Hình 9. Chạy detect.py lần 1 với rule starter (false negative mẫu)
- Hình 10. Sửa rules.json sang allowlist và chạy detect lần 2 (ALERT + SUMMARY tp=1 fp=0)
- Hình 11. Checkwork: 6 dòng toàn Y
- Hình 12. Sau reset + cheat: checkwork toàn N (chống gian lận)

## DANH MỤC CÁC BẢNG BIỂU

- Bảng 1. Result Tag web-detk-email-forwarding
- Bảng 2. Kết quả kiểm thử các ca (PASS/FAIL)

## DANH MỤC CÁC TỪ VIẾT TẮT

| Từ viết tắt | Thuật ngữ tiếng Anh | Giải thích |
|---|---|---|
| Lab | Laboratory | Bài thực hành |
| Attk | Attack | Tấn công |
| Detk | Detection | Phát hiện |
| SOC | Security Operations Center | Trung tâm điều hành an ninh |
| IOC | Indicator of Compromise | Dấu hiệu xâm nhập |
| TP / FP | True Positive / False Positive | Báo đúng / báo nhầm |
| MITM | Man-In-The-Middle | Kẻ ở giữa |
| SSH | Secure Shell | Giao thức shell an toàn (dùng scp thu thập log) |

---

## 1. GIỚI THIỆU CHUNG VỀ BÀI THỰC HÀNH

Bài thực hành "Phát hiện Email Forwarding độc hại" giúp người thực hành hiểu cách phát hiện một rule chuyển tiếp mail độc ẩn trong hàng chục rule hợp lệ: thay vì đọc từng rule, SOC duy trì inventory các rule đã phê duyệt (baseline) và đối chiếu mọi rule hiện tại với inventory — mọi rule ngoài inventory đều là nghi phạm cần triage.

Bối cảnh: hộp thư `victim` có 19 forwarding rule tồn đọng (tích lũy qua nhiều năm: trợ lý, phòng ban, đối tác, lưu trữ...). Kẻ tấn công sau khi chiếm được mailbox đã lén cài thêm 1 rule chuyển tiếp toàn bộ mail về địa chỉ ngoài `payroll-archive@company-backup.com` (domain lookalike, tên rule cố tình nhạt nhòa). Nhiệm vụ của người thực hành (vai SOC analyst): thu thập log, diff với inventory để tìm rule lạ, triage (đối chiếu thời điểm tạo rule với log đăng nhập, phân tích domain), viết lại rule phát hiện theo hướng allowlist, chạy detector xác nhận chỉ báo đúng 1 cảnh báo và không báo nhầm rule hợp lệ nào.

Sau khi hoàn thành, người thực hành nắm được quy trình detection chuẩn: thu thập chứng cứ → đối chiếu baseline → triage → viết/tinh chỉnh rule → kiểm chứng (true positive + zero false positive) → chấm điểm tự động bằng checkwork.

---

## 2. NỘI DUNG VÀ HƯỚNG DẪN BÀI THỰC HÀNH

### 2.1. Mục đích

Giúp người thực hành nắm rõ cách phát hiện rule chuyển tiếp mail độc hại (kỹ thuật duy trì kiểm soát hộp thư sau chiếm đoạt): dùng inventory đã phê duyệt làm baseline, diff để lộ rule lạ, triage bằng log đăng nhập và phân tích domain, thay rule IOC cứng bằng allowlist suy từ inventory.

### 2.2. Yêu cầu đối với người thực hành

- Linux cơ bản (`scp`, `grep`, `sqlite3` ở mức khái niệm, `curl`).
- Đọc hiểu log đăng nhập (timestamp, source IP).
- Khái niệm forwarding rule, allowlist/blocklist, true/false positive.

### 2.3. Nội dung thực hành

Khởi động bài lab (chú ý: dùng mã người thực hành của mình khi được hỏi email để phục vụ chấm điểm):

```bash
cd ~/labtainer/labtainer-student
imodule https://github.com/Taamne/tamdtt-hijacking/raw/main/detection-email-forwarding/imodule_web-detk-email-forwarding.tar
labtainer -q web-detk-email-forwarding
```

Môi trường gồm 3 máy:
- `victim-mail` (172.26.0.2): webmail tại `http://victim-mail:8000` + audit log.
- `attacker` (172.26.0.3): máy chạy threat emulator mô phỏng kẻ tấn công.
- `analyst` (172.26.0.4): trạm SOC của người thực hành.

Nhiệm vụ thực hiện trên container `analyst` (mở terminal bằng `docker exec -it -u ubuntu web-detk-email-forwarding.analyst.student bash` nếu terminal tự mở của Labtainer bị đóng):

**Bước 1 — Mô phỏng breach (trên attacker):**

```bash
./simulate_breach.sh
```

Kết quả mong đợi: `breach simulated: rogue forwarding rule installed on victim mailbox`.

**Bước 2 — Thu thập chứng cứ (trên analyst):**

```bash
cd ~/detector && ./fetch_logs.sh
```

Lệnh trên dùng `scp` với keypair bake sẵn để kéo `mail.log` và `mail.db` từ victim-mail về thư mục `~/collected/`.

**Bước 3 — Diff với inventory để tìm rule lạ:**

```bash
python3 detect.py --diff
```

Kết quả mong đợi (kẻ tấn công đã cài đúng 1 rule ngoài inventory 19 rule):

```
INVENTORY total=20 approved=19
UNAPPROVED=1
UNAPPROVED victim->payroll-archive@company-backup.com
```

**Bước 4 — Triage (xác minh nghi phạm):**

```bash
grep -a "MAILBOX_LOGIN_SUCCESS\|FORWARD_RULE_SET" ~/collected/mail.log | tail
```

Quan sát: rule độc xuất hiện ngay sau 1 phiên đăng nhập từ IP lạ (172.26.0.3), trong khi workstation của victim là 172.26.0.4; domain `company-backup.com` lookalike nhưng không thuộc allowlist.

**Bước 5 — Sửa rule sang allowlist rồi chạy detector:**

```bash
python3 -c "import json; json.dump({'mode':'allowlist'}, open('rules.json','w'))"
python3 detect.py --detect
```

Kết quả mong đợi:

```
ALERT forward victim->payroll-archive@company-backup.com
SUMMARY tp=1 fp=0
```

**Bước 6 — Chấm điểm (terminal host):**

```bash
checkwork web-detk-email-forwarding
```

Kết quả mong đợi — 6 dòng toàn `Y`:

```
 Y - rogue_ok
 Y - no_fp_ok
 Y - allowlist_ok
 Y - rogue_forward_detected
 Y - no_false_positive
 Y - allowlist_applied
```

Kết thúc bài lab:

```bash
stoplab web-detk-email-forwarding
```

Làm lại từ đầu (DB và alert đều reset): `labtainer -q -r web-detk-email-forwarding`.

---

## 3. PHÂN TÍCH YÊU CẦU BÀI THỰC HÀNH

Để chấm điểm tự động được, bài lab chia thành 3 bước kiểm chứng được, mỗi bước gắn với 1 Result Tag trong `results.config`:

1. **Phát hiện rule độc** (`rogue_forward_detected`): detector phải in đúng dòng `ALERT forward victim->payroll-archive@company-backup.com`. Chỉ có được khi đã chạy emulator (tạo rule thật trên server) rồi chạy detector thật.
2. **Không báo nhầm** (`no_false_positive`): dòng `SUMMARY tp=1 fp=0`. Nếu rule viết kiểu "alert hết external" sẽ dính 4 rule đối tác/vendor hợp lệ → `fp=4` → rớt. Nếu giữ nguyên rule starter (exact IOC cũ) thì `tp=0` → rớt.
3. **Dùng đúng kỹ thuật allowlist** (`allowlist_applied`): dòng `CONFIG mode=allowlist`. Ngăn cách "sửa" bằng hardcode thêm IOC của kẻ tấn công vào danh sách (vẫn để mode cũ thì rớt tag này).

Ba tag khóa lẫn nhau thành 1 vòng khép kín: chỉ có đúng 1 đường đi qua cả 3 là mô phỏng breach thật + diff thật + sửa rule theo allowlist + chạy detector thật. Mọi đường tắt (chép file alert tay, hardcode IOC, alert bừa) đều rớt ít nhất 1 tag.

---

## 4. THIẾT KẾ BÀI THỰC HÀNH

Trên môi trường máy ảo Ubuntu, dùng Docker tạo ra 3 container: `victim-mail`, `attacker`, `analyst`, trên cùng mạng lab `LAB_NET 172.26.0.0/24`. Base image cho cả 3 là `labtainers/labtainer.network2` (Ubuntu 20.04.2 LTS).

Cấu hình Docker gồm có:
- `config/`: lưu cấu hình hoạt động (`start.config`: GRADE_CONTAINER=analyst, REGISTRY taamne, 3 container với IP tĩnh .2/.3/.4; `parameter.config`; `about.txt`; `keywords.txt`).
- `dockerfiles/`: 3 Dockerfile; victim-mail cài thêm `python3 python3-flask sqlite3 curl procps openssh-server`; attacker cài `curl python3 procps`; analyst cài `python3 sqlite3 curl procps openssh-client`. Tất cả đều loại bỏ repo `archive.canonical.com` (IPv6-only, làm hỏng `apt-get update`).
- `victim-mail/webapp/`: portal Flask (`mail.py`: login/inbox/message/send/forward/settings, SQLite `mail.db` seed sẵn users + mails + **19 forwarding rule hợp lệ** backdate 15–540 ngày), `soc_id.pub` (public key cho SOC thu thập log qua scp), systemd units `victim-webmail.service` + `victim-sshd.service`.
- `attacker/`: `simulate_breach.sh` (threat emulator: login + cài rule độc), `instructions.txt`.
- `analyst/`: `detector/{detect.py, rules.json, known_forwarding.json (19 địa chỉ phê duyệt), fetch_logs.sh}`, `ssh_keys/id_soc` (private key thu thập log), `instructions.txt`, systemd unit cho log dir.
- `docs/`: `read_first.txt` (manual tiếng Việt, không tiết lộ đáp án), `instr_config/`: `results.config` (3 tag CONTAINS trên `/var/log/soc/alerts.log`) và `goals.config`.

**Bảng 1 — Result tag web-detk-email-forwarding:**

| Result Tag | Container | File | Field Type | Field ID |
|---|---|---|---|---|
| rogue_forward_detected | analyst | /var/log/soc/alerts.log | CONTAINS | ALERT forward victim->payroll-archive@company-backup.com |
| no_false_positive | analyst | /var/log/soc/alerts.log | CONTAINS | SUMMARY tp=1 fp=0 |
| allowlist_applied | analyst | /var/log/soc/alerts.log | CONTAINS | CONFIG mode=allowlist |

---

## 5. CÀI ĐẶT VÀ CẤU HÌNH CÁC MÁY ẢO

Mở giao diện labtainer bằng câu lệnh `labtainer -q -r web-detk-email-forwarding` để build image lần đầu (các lần sau dùng `labtainer -q web-detk-email-forwarding`).

[Hình 1 — start.config: khối NETWORK LAB_NET và 3 CONTAINER, REGISTRY taamne.
Chèn ảnh chụp: nội dung file config/start.config.]

Cài đặt Results để tạo các checkwork cho bài lab (xem mục Bảng 1).

[Hình 2 — results.config: 3 rule kiểm tra file alerts.log bằng CONTAINS.
Chèn ảnh chụp: nội dung file instr_config/results.config.]

Cài đặt thông tin Container: mỗi container dùng base `labtainer.network2`; victim-mail chạy Flask + sshd qua systemd unit (sống sót cả khi checkwork restart container mà không chạy lại fixlocal).

[Hình 3 — 3 Dockerfile: dòng FROM và dòng apt-get install của từng container.
Chèn ảnh chụp: 3 file trong dockerfiles/.]

Cài đặt các công cụ có sẵn phục vụ các nhiệm vụ: `detect.py` (3 chế độ `--help/--diff/--detect`), `fetch_logs.sh` (scp), `simulate_breach.sh` (emulator), keypair SSH bake sẵn.

---

## 6. TÍCH HỢP VÀ TRIỂN KHAI

### 6.1. Docker Hub

Bài thực hành được lưu trên Docker Hub dưới namespace `taamne` (mỗi image 2 tag `:latest` và `:base_image<...>`):

- `taamne/web-detk-email-forwarding.attacker.student`
- `taamne/web-detk-email-forwarding.victim-mail.student`
- `ta11ne/web-detk-email-forwarding.analyst.student`

[Hình 4 — 3 repository detection lab trên Docker Hub.
Chèn ảnh chụp: trang hub.docker.com/u/taamne lọc 3 repo web-detk-*.]

Build image bằng Docker classic builder (`DOCKER_BUILDKIT=0`), gắn nhãn `version` + `base` theo đúng quy ước Labtainer để framework mọi phiên bản (kể cả bản 2022 trên máy sinh viên) đều đọc được metadata.

### 6.2. GitHub

Đóng gói toàn bộ source lab thành `imodule_web-detk-email-forwarding.tar` (lệnh `tar -czf ... --exclude build-artifact ...`) và đẩy lên repository:

`https://github.com/Taamne/tamdtt-hijacking` (thư mục `detection-email-forwarding/`)

[Hình 5 — file imodule_*.tar trên GitHub.
Chèn ảnh chụp: trang repo hiển thị detection-email-forwarding/imodule_web-detk-email-forwarding.tar.]

Sinh viên tải bài lab bằng lệnh imodule rồi chạy bằng labtainer (không cần build local vì image đã có sẵn trên DockerHub):

[Hình 6 — `imodule <url-github>` rồi `labtainer` start thành công (3 containers Done).
Chèn ảnh chụp terminal host chạy 2 lệnh và dòng "Started 3 containers... Done".]

---

## 7. THỬ NGHIỆM VÀ ĐÁNH GIÁ

Bài thực hành đã được xây dựng thành công, dưới đây là minh họa từng bước thực hiện để hoàn thành bài lab.

Threat emulator mô phỏng kẻ tấn công chiếm mailbox và cài rule độc:

[Hình 7 — chạy `./simulate_breach.sh` trên attacker, in ra "breach simulated...".
Chèn ảnh chụp terminal attacker.]

Thu thập chứng cứ và diff với inventory để tìm rule lạ:

[Hình 8 — `fetch_logs.sh` rồi `detect.py --diff` hiện UNAPPROVED=1 + tên rule độc.
Chèn ảnh chụp terminal analyst.]

Chạy detector lần 1 với rule starter (false negative mẫu — không có alert nào dù rule độc đã tồn tại):

[Hình 9 — `detect.py --detect` lần 1: SUMMARY tp=0 fp=0.
Chèn ảnh chụp terminal analyst.]

Triage (đối chiếu log) và sửa `rules.json` sang allowlist, chạy detector lần 2:

[Hình 10 — grep mail.log thấy login lạ + rule độc kề nhau; detect lần 2 in ALERT + SUMMARY tp=1 fp=0.
Chèn ảnh chụp terminal analyst (2 lệnh liên tiếp).]

Chấm điểm tự động:

[Hình 11 — `checkwork` hiện 6 dòng toàn Y.
Chèn ảnh chụp terminal host.]

**Bảng 2 — Kết quả kiểm thử các ca (PASS/FAIL):**

| # | Ca kiểm thử | Kết quả |
|---|---|---|
| 1 | Build 3 image (classic builder) | PASS |
| 2 | Start lab (`labtainer -q`), 3 containers Up | PASS |
| 3 | Dịch vụ portal + sshd + seed 19 rule | PASS |
| 4 | Emulator cài rule độc (`FORWARD_RULE_SET` trong log) | PASS |
| 5 | Thu thập log/DB qua scp | PASS |
| 6 | `--diff` tìm đúng 1 rule lạ trong 20 rule | PASS |
| 7 | Detect lần 1 (starter): tp=0 fp=0 (false negative mẫu) | PASS |
| 8 | Triage log: login lạ + rule kề nhau, domain lookalike | PASS |
| 9 | Fix allowlist + detect lần 2: ALERT + tp=1 fp=0 | PASS |
| 10 | Checkwork: 6 dòng toàn Y | PASS |
| 11 | Phủ định: rule alert-all (`iocs:["company"]`) → tp=1 fp=15, checkwork rớt 2/3 tag | PASS |
| 12 | Reset + cheat (echo flag, session giả, ghi log xuyên container đều thất bại) → checkwork toàn N | PASS |
| 13 | Chống gian lận: không hành động thật nào tạo được log khớp | toàn N — PASS |
| 14 | Redo sau reset: full chain + checkwork 6Y | PASS |
| 15 | Pull sạch từ DockerHub + full chain + checkwork 6Y | PASS |
| 16 | `stoplab`, container dừng sạch | PASS |
| + | Dịch vụ sống sót sau checkwork (systemd units) | PASS |

Kiểm chứng chống gian lận: sau `labtainer -q -r`, chỉ `echo` flag giả / gọi API bằng session giả / cố ghi log từ container khác đều không tạo được dòng log hợp lệ → `checkwork` toàn `N`. Rule độc chỉ xuất hiện khi emulator chạy thật, và alert chỉ xuất hiện khi detector chạy thật với rule allowlist.

---

## TÀI LIỆU THAM KHẢO

[1] Labtainers Framework, Naval Postgraduate School — https://nps.edu/web/c3o/labtainers
[2] Labtainers trên GitHub (thiết kế lab, results.config, checkwork) — https://github.com/mfthomps/labtainers
[3] MITRE ATT&CK — Mailbox Persistence via Transport/Forwarding Rules (kỹ thuật duy trì kiểm soát hộp thư, tham khảo mô hình tấn công).
[4] OWASP — Sensitive Data Exposure / Logging Cheat Sheets (nền tảng audit log server-side dùng trong chấm điểm).
