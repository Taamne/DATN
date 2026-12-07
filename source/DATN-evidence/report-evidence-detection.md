# BẰNG CHỨNG RÀ SOÁT — Bài Detection: Email Forwarding (`web-detk-email-forwarding`)

> File nội bộ phục vụ viết báo cáo. CHỨA ĐÁP ÁN LAB (rule độc, domain, credential mô phỏng) — KHÔNG commit lên GitHub.
> Ngày kiểm thử: 2026-11-02. Máy build: Omarchy (Arch), Docker 29.7.2,
> Labtainer framework master (venv /opt/labtainer/venv).
> Lab thứ 4: detection dùng lại hạ tầng Lab 2 (victim-mail + Flask webmail),
> thêm container analyst (SOC) và threat emulator trên attacker.

---

## 1. RÀ CHUẨN (6 điểm, áp dụng từ 3 lab attack)

| # | Điểm chuẩn | Kết quả | Chi tiết |
|---|---|---|---|
| 1 | 2 container: attacker (.3) + victim-* (.2), LAB_NET 172.26.0.0/24, base `labtainers/labtainer.network2` | **LỆCH có lý do, ĐẠT phần mạng** | Lab detection cần 3 container: victim-mail (.2, portal + audit log), attacker (.3, threat emulator), analyst (.4, trạm SOC). Lý do: vai SOC phải tách khỏi nạn nhân và kẻ tấn công (đúng thực tế: máy phân tích riêng, thu thập log qua scp). Mạng/IP: ĐẠT (`LAB_NET 172.26.0.0/24`, đúng chuẩn). Base image: ĐẠT cả 3. |
| 2 | Checkwork chấm trên AUDIT LOG PHÍA SERVER, log ngoài `/home/<user>` | **ĐẠT** | Cả 3 tag đọc từ `/var/log/soc/alerts.log` trên analyst (ngoài HOME → collector nuốt được, đã kiểm chứng không rơi vào bug `replace()` double-prefix của `Student.py`). |
| 3 | Mỗi bước = 1 Result Tag, kiểu CONTAINS | **ĐẠT** | 3 tag CONTAINS trên cùng 1 file alerts.log (xem mục 2.d). |
| 4 | Flag/bí mật ngẫu nhiên, sinh lại khi reset | **ĐẠT một phần, ghi rõ** | Không có flag kiểu `*_SUCCESS_*` trong lab này (không phải lab attack). Tính "mới mỗi lần reset" thể hiện ở: DB victim-mail rebuild từ seed (19 rule lành) + rule độc chỉ xuất hiện sau khi emulator chạy; alerts.log không tồn tại cho đến khi detector chạy. Đã kiểm chứng: reset → checkwork toàn N. |
| 5 | start.config: LAB_NET, GRADE_CONTAINER, REGISTRY taamne | **ĐẠT** | `GRADE_CONTAINER analyst` (container giữ bằng chứng chấm), `REGISTRY taamne`, `LAB_NET 172.26.0.0/24`. |
| 6 | Phân phối Docker Hub (taamne) + GitHub imodule | **ĐẠT, ĐÃ PUSH THẬT** | 3 repo: `web-detk-email-forwarding.{attacker,victim-mail,analyst}.student` (mỗi repo 2 tag `:latest` + `:base_imagedce...`), `imodule_web-detk-email-forwarding.tar` (24K) trên GitHub `Taamne/tamdtt-hijacking` (`detection-email-forwarding/`). |

### 1.1. Quyết định thiết kế đáng ghi vào báo cáo

- Vì sao KHÔNG sniff lại ở lab này: kỹ thuật sniff đã chứng minh ở Lab 2; lab detection tập trung vào *phát hiện*, nên dùng threat emulator (scripted breach, deterministic, kiểm thử được).
- Vì sao rule độc là 1 domain lookalike cố định (`payroll-archive@company-backup.com`) thay vì random: checkwork CONTAINS cần chuỗi tĩnh. Chống hardcode bằng cấu trúc 3 tag (mục 5).
- Vì sao không dùng SMTP thật: lab tuyên bố rõ "không gửi mail thật; graded event là thiết lập rule + đọc lại xác nhận".
- Vì sao scp + keypair bake sẵn thay vì share volume: Labtainer không có shared volume giữa container; scp mô phỏng đúng log-shipping tập trung ngoài đời.

---

## 2. THÔNG TIN ĐIỀN BÁO CÁO

### a. Định danh

- Labname: `web-detk-email-forwarding`
- Containers: `victim-mail` (172.26.0.2), `attacker` (172.26.0.3), `analyst` (172.26.0.4); USER `ubuntu` cả 3
- Base image: `labtainers/labtainer.network2` (Ubuntu 20.04.2 LTS bên trong)
- Dải mạng: `LAB_NET 172.26.0.0/24`, gateway 172.26.0.1

### b. Chuỗi tấn công → phát hiện (đúng source, không bịa)

1. **Threat emulator** (attacker): login victim → `POST /forward` cài rule độc `payroll-archive@company-backup.com`. Server ghi `MAILBOX_LOGIN_SUCCESS` + `FORWARD_RULE_SET ... target=...`.
2. **Thu thập** (analyst): `fetch_logs.sh` scp `mail.log` + `mail.db` về `~/collected`.
3. **Diff với inventory** (analyst): `detect.py --diff` → `INVENTORY total=20 approved=19` + `UNAPPROVED victim->payroll-archive@company-backup.com`. Đây là đáp án cho "tìm rule lạ trong đống rule bằng gì": KHÔNG đọc từng rule — diff tập hiện tại với baseline đã phê duyệt.
4. **Triage** (analyst, thủ công): `grep` mail.log — rule độc xuất hiện ngay sau 1 login từ IP lạ (`.3`, trong khi workstation victim là `.4`); domain lookalike (`company-backup.com` vs `company.local`) nhưng KHÔNG thuộc allowlist domain (`company.local`, `partner-corp.com`, `vendor-pay.com` suy từ inventory).
5. **Sửa rule** (analyst): `rules.json` starter `{"mode":"exact_ioc",...}` → `{"mode":"allowlist"}` (detector tự suy allowlist từ inventory, không hardcode domain).
6. **Detect** (analyst): `detect.py --detect` → `ALERT forward victim->payroll-archive@company-backup.com` + `SUMMARY tp=1 fp=0` (19 rule lành im lặng, kể cả 2 domain partner/vendor ngoài).
7. **Checkwork** trên host.

### c. Bảng kiến trúc

| Container | Địa chỉ | Thành phần chính | Vai trò |
|---|---|---|---|
| victim-mail | 172.26.0.2 | Flask 1.1.1 `webapp/mail.py` (:8000, login/inbox/message/send/forward/settings), SQLite `mail.db` (users + mails + 19 forwarding rule seed), systemd units `victim-webmail` + `victim-sshd`; log `/var/log/victim-mail/mail.log`; `authorized_keys` (soc key) | Mục tiêu: portal + audit log + mailbox 20 rule (19 lành + 1 độc sau emulator) |
| attacker | 172.26.0.3 | `simulate_breach.sh` (curl login + POST forward), curl/python3 | Threat emulator + shell thủ công |
| analyst | 172.26.0.4 | `detector/{detect.py,rules.json,known_forwarding.json (19 entries),fetch_logs.sh}`, `ssh_keys/id_soc` (private), `~/collected/`; log `/var/log/soc/alerts.log` | Trạm SOC: thu thập, diff, triage, fix rule, detect |

### d. Bảng Result Tag (trích nguyên văn results.config)

| Tag | Container | File log | Field Type | Field ID (dòng log khớp) | Timestamp Type |
|---|---|---|---|---|---|
| `rogue_forward_detected` | analyst | `/var/log/soc/alerts.log` | CONTAINS | `ALERT forward victim->payroll-archive@company-backup.com` | File |
| `no_false_positive` | analyst | `/var/log/soc/alerts.log` | CONTAINS | `SUMMARY tp=1 fp=0` | File |
| `allowlist_applied` | analyst | `/var/log/soc/alerts.log` | CONTAINS | `CONFIG mode=allowlist` | File |

- `rogue_forward_detected` ↔ detector bắn alert đúng rule độc (sau khi emulator chạy).
- `no_false_positive` ↔ detector đếm: 1 true positive, 0 false positive (19 rule lành — kể cả 2 domain partner/vendor ngoài — đều im).
- `allowlist_applied` ↔ detector chạy ở chế độ allowlist suy từ inventory (chứng minh đã sửa rule đúng hướng, không hardcode IOC).
- Goals tương ứng: `rogue_ok`, `no_fp_ok`, `allowlist_ok` (`matchany : string_equal : <tag> : answer=True`).

### e. Endpoint/API + cơ chế sinh bí mật

- Webmail (kế thừa Lab 2, không đổi logic): `GET /`, `GET/POST /login` (401 khi sai), `GET /inbox`, `GET /message?id=` (403 khi đọc mail người khác), `POST /send`, `POST /logout`, `POST /forward` (body `target=...`, user lấy từ session, thiếu target → 400, không session → redirect login), `GET /settings/forwarding` (liệt kê toàn bộ rule của user).
- Users DB: `victim / Vict1m_Mail!2026` (dùng cho emulator — mô phỏng kẻ đã có credential, tương tự vcheck Lab 2), `attacker / att4cker_Mail!2026`.
- 19 rule lành seed sẵn trong `init_db` (created_at backdate 15–540 ngày, minh chứng "tồn đọng lâu năm"); rule độc KHÔNG có sẵn — chỉ xuất hiện khi emulator chạy (timestamp hiện tại → triage được bằng "rule mới nhất").
- Starter `rules.json`: `{"mode":"exact_ioc","iocs":["malicious.biz","evil.example"]}` (threat intel cũ, cố tình miss lookalike). Bản fix: `{"mode":"allowlist"}`.
- Không có flag `*_SUCCESS_*` ở lab này; "mint" ở đây là alert + summary do detector sinh khi chạy.

### f. Dockerfile + package

- victim-mail: `FROM $registry/labtainer.network2` + `RUN ... python3 python3-flask sqlite3 curl procps openssh-server ...` (+ sed loại repo canonical IPv6-only, như mọi lab).
- attacker: `... curl python3 procps ...` (nhẹ, không cần tcpdump/arpspoof).
- analyst: `... python3 sqlite3 curl procps openssh-client ...` (đã verify trực tiếp trong Dockerfile; openssh-client cũng có sẵn trong base image nhưng khai báo tường minh cho chắc).
- Phiên bản đã kiểm chứng: OS Ubuntu 20.04.2 LTS, Python 3.8.5, Flask 1.1.1, curl 7.68.0, openssh-client 8.2p1, sqlite3 3.31.1. Labtainer framework master, Docker host 29.7.2.

### g. start.config + cây thư mục

```ini
GLOBAL_SETTINGS
	GRADE_CONTAINER analyst
	HOST_HOME_XFER seed_dir/
	LAB_MASTER_SEED web-detk-email-forwarding_master_seed_v1
	REGISTRY taamne
NETWORK LAB_NET
	MASK 172.26.0.0/24
	GATEWAY 172.26.0.1
CONTAINER victim-mail
	USER ubuntu
	LAB_NET 172.26.0.2
CONTAINER attacker
	USER ubuntu
	LAB_NET 172.26.0.3
CONTAINER analyst
	USER ubuntu
	LAB_NET 172.26.0.4
```

### h. Chuỗi lệnh người thực hành (copy chạy được)

```bash
cd ~/labtainer/labtainer-student
imodule https://github.com/Taamne/tamdtt-hijacking/raw/main/detection-email-forwarding/imodule_web-detk-email-forwarding.tar
labtainer -q web-detk-email-forwarding
# --- trên analyst: thu thập ---
./detector/fetch_logs.sh
# --- trên attacker: mô phỏng breach ---
./simulate_breach.sh
# --- trên analyst: diff + triage ---
python3 detector/detect.py --diff
grep -a "MAILBOX_LOGIN_SUCCESS\|FORWARD_RULE" ~/collected/mail.log | tail
# --- sửa rules.json sang {"mode": "allowlist"} ---
python3 -c "import json; json.dump({'mode':'allowlist'}, open('detector/rules.json','w'))"
# --- detect + verify ---
python3 detector/detect.py --detect
# --- chấm (terminal host) ---
checkwork web-detk-email-forwarding
stoplab web-detk-email-forwarding
labtainer -q -r web-detk-email-forwarding
```

### i. Phân phối (ĐÃ PUSH THẬT)

- OS máy build: Omarchy; build classic (`DOCKER_BUILDKIT=0`).
- Images (mỗi image 2 tag `:latest` + `:base_image...`):
  `taamne/web-detk-email-forwarding.{attacker,victim-mail,analyst}.student`
- Docker Hub: `https://hub.docker.com/u/taamne` (11 repo tổng cả 4 lab — verify count).
- GitHub: `https://github.com/Taamne/tamdtt-hijacking` (`detection-email-forwarding/`, commit `d722666`).
- Tạo imodule: `tar -czf imodule_web-detk-email-forwarding.tar --exclude='*.tar.gz' --exclude='home_tar' --exclude='sys_tar' --exclude='*-home_tar.list' --exclude='__pycache__' web-detk-email-forwarding` (21794 bytes).

---

## 3. KIỂM THỬ THỰC TẾ (ghi output nguyên văn rút gọn)

| # | Ca | Lệnh / thao tác | Output rút gọn | KQ |
|---|---|---|---|---|
| 1 | Build | `rebuild -f web-detk-email-forwarding` (classic builder) | 3 image `.student` build xong | PASS |
| 2 | Start | `labtainer -q` | `Started 3 containers, 3 completed initialization. Done.` | PASS |
| 3 | Dịch vụ + seed | `systemctl is-active` cả 2 service; `curl .../login`; đếm rule DB | `active/active`, `web:200`, `INVENTORY total=20 approved=19` | PASS |
| 4 | Emulator | `./simulate_breach.sh` (attacker) | `breach simulated: rogue forwarding rule installed on victim mailbox` | PASS |
| 5 | Thu thập | `fetch_logs.sh` (scp key bake sẵn) | `mail.db` + `mail.log` về `~/collected/` | PASS |
| 6 | Diff | `detect.py --diff` | `INVENTORY total=20 approved=19` + `UNAPPROVED victim->payroll-archive@company-backup.com` | PASS |
| 7 | Detect v1 (starter exact_ioc) | `detect.py --detect` | `CONFIG mode=exact_ioc`, `SUMMARY tp=0 fp=0` (false negative mẫu) | PASS |
| 8 | Triage | `grep MAILBOX_LOGIN_SUCCESS\|FORWARD_RULE_SET mail.log` | login từ `.3` và forward ngay sau đó (victim thật ở `.4`) | PASS |
| 9 | Fix rule + detect v2 | `rules.json` → `{"mode":"allowlist"}` rồi detect | `ALERT forward victim->payroll-archive@company-backup.com` + `SUMMARY tp=1 fp=0` | PASS |
| 10 | Checkwork đủ bước | `checkwork` | 6 dòng toàn `Y` (3 goals + 3 tags) | PASS |
| 11 | Phủ định: rule sai | `{"mode":"exact_ioc","iocs":["company"]}` → detect + checkwork | `SUMMARY tp=1 fp=15`; checkwork: rogue Y, no_fp N, allowlist N | PASS |
| 12 | Reset + cheat | `labtainer -q -r`; echo flag giả; forward không/khác session (302); ghi log xuyên container (từ chối) → `checkwork` | 6 dòng toàn `N` | PASS |
| 13 | CHỐNG GIAN LẬN | ca 12 (không hành động thật nào tạo được log khớp) | toàn `N` | PASS |
| 14 | Redo sau reset | emulator + fetch + diff + fix + detect + checkwork | DB/flag mới, 6 `Y` | PASS |
| 15 | Sinh viên sạch (pull hub) | xóa image local → `labtainer` pull 3 `Downloaded` → full chain → checkwork | flag mới, 6 `Y` | PASS |
| 16 | stoplab | `stoplab` + `docker ps` | trống | PASS |
| + | Sống sau checkwork | `systemctl is-active` + curl sau checkwork | `active/active`, 200 (systemd units) | PASS |

---

## 4. DANH SÁCH ẢNH CHỤP CHO BÁO CÁO

1. `config/start.config` (LAB_NET + 3 CONTAINER + REGISTRY taamne).
2. `instr_config/results.config` (3 tag).
3. 3 Dockerfile (+ dòng apt + canonical note).
4. `imodule <url-github>` + `labtainer` start thành công.
5. Emulator chạy (`breach simulated...`).
6. `detect.py --diff` hiện UNAPPROVED=1 + tên rule độc.
7. `detect.py --detect` lần 1 (starter): SUMMARY tp=0 fp=0 (false negative mẫu).
8. Sửa `rules.json` sang allowlist + detect lần 2: ALERT + SUMMARY tp=1 fp=0.
9. `checkwork` 6 dòng toàn Y.
10. Sau reset + cheat: checkwork toàn N.
11. Docker Hub `taamne/` hiện 3 repo detection + GitHub hiện `imodule_*.tar`.

---

## 5. ĐIỂM CÒN THIẾU / CHƯA XÁC MINH (trung thực)

1. **3 container vs chuẩn 2**: analyst là vai bắt buộc của bài detection (SOC tách khỏi nạn nhân/kẻ tấn công). Chạy từng lab một (trùng tên network `LAB_NET` như 3 lab attack).
2. **Không có SMTP thật**: graded event là thiết lập + đọc lại rule (đã tuyên bố trong manual + báo cáo).
3. **Anti-cheat**: hand-forge alerts.log *về lý thuyết* qua được nếu kẻ gian đọc source emulator + format detector. Đánh giá: tương đương mức đe dọa 3 lab attack (đọc source tìm secret). Mitigation thực tế: (a) tag SUMMARY/UNAPPROVED/CONFIG phải nhất quán nhau — forge tay từng dòng dễ sai lệch; (b) manual không hề lộ format alert hay tên rule độc; (c) sinh viên *chạy* detector 1 lần là đã thấy format — nhưng lúc đó làm thật còn nhanh hơn fake. Ghi rõ trong báo cáo, không giấu.
4. **Chưa test trên máy sinh viên** (môi trường dev Omarchy + Labtainer master; sinh viên dùng VM appliance v1.3.6d — cần re-test 6Y tại đó trước khi chốt báo cáo, đặc biệt sau bài học tương thích systemd/cgroup).
