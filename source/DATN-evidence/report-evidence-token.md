# BẰNG CHỨNG RÀ SOÁT — Bài Token Hijacking (`web-attk-token-hijacking`)

> File nội bộ phục vụ viết báo cáo. CHỨA CREDENTIAL/ĐÁP ÁN LAB — KHÔNG commit lên GitHub.
> Ngày rà soát: 2026-10-13. Máy build: Omarchy 4.0.4 (kernel 7.2.5-3-omarchy), Docker 29.7.2.
> Labtainer: branch `master` commit `c257905`, `framework_version = 3`.

---

## 1. RÀ CHUẨN (6 điểm tham chiếu từ bài Account Hijacking)

| # | Điểm chuẩn | Kết quả | Chi tiết |
|---|---|---|---|
| 1 | Đúng 2 container: attacker (172.26.0.3) + victim-* (172.26.0.2), LAB_NET 172.26.0.0/24, base `labtainers/labtainer.network2` | **LỆCH (container) / ĐẠT sau sửa (mạng)** | Lab có **3 container** (thêm `victim` 172.26.0.4 chạy script giữ session sống). Khác bài Email: về lý thuyết CÓ THỂ gộp poller vào victim-portal (localhost vẫn giữ session được) để còn 2 container, nhưng đó là rework cấu trúc (sửa code + rebuild + retest + republish) — đề xuất làm follow-up, đợt này giữ 3 để đồng dạng 2 lab Identity&Session. Base image: ĐẠT (cả 3 `FROM $registry/labtainer.network2`). Mạng: ban đầu LỆCH (`TOK_NET` 172.28.0.0/24) → **ĐÃ SỬA** về `LAB_NET 172.26.0.0/24`, `.2/.3/.4` (mục 1.1). |
| 2 | Checkwork chấm trên AUDIT LOG PHÍA SERVER, log ngoài `/home/<user>` | **ĐẠT 3/3** | Cả 3 tag đều từ `/var/log/victim-portal/portal.log` trên victim-portal. |
| 3 | Mỗi bước = 1 Result Tag, kiểu CONTAINS, khớp dòng log có `src=172.26.0.3` | **ĐẠT sau sửa** | 3 tag CONTAINS khớp đúng `src=172.26.0.3` (ban đầu 172.28.0.3 → **ĐÃ SỬA**). |
| 4 | Flag hậu tố ngẫu nhiên, sinh lại mỗi reset | **ĐẠT** | `TOKEN_HIJACK_SUCCESS_` + `secrets.token_hex(3)` lúc tạo DB; kiểm chứng qua nhiều vòng: `4ed0da` → `49dd39` → `ecb828` → `0285ae` → `0bc7b5` → `8eb4df`. Token session cũng random mỗi login (`secrets.token_hex(16)`). |
| 5 | start.config: LAB_NET, GRADE_CONTAINER = victim container, registry = taamne | **ĐẠT** | `GRADE_CONTAINER victim-portal`, `REGISTRY taamne`, `LAB_NET 172.26.0.0/24` (sau sửa). |
| 6 | Phân phối Docker Hub (taamne) + GitHub imodule | **ĐẠT, ĐÃ PUSH THẬT** | 3 repo trên hub (mục i), `imodule_web-attk-token-hijacking.tar` (17120 bytes) trên GitHub. |

### 1.1. ĐÃ SỬA trong đợt rà soát này (ghi rõ thay đổi)

1. `config/start.config`: `TOK_NET 172.28.0.0/24` → `LAB_NET 172.26.0.0/24` (network + 3 IP).
2. `instr_config/results.config`: 3 pattern `src=172.28.0.3` → `src=172.26.0.3`.
3. `attacker/instructions.txt`: `172.28.0.2` → `172.26.0.2`.
4. Đồng bộ bản copy `.tmp/.../start.config` (Labtainer start dùng bản staged này — bẫy đã gặp), rebuild image attacker (instructions.txt nằm trong image), repush attacker, đóng lại imodule.tar, push GitHub (commit `6f1de0f`).
5. KHÔNG đổi: code portal, DB, systemd units, Docker images victim-portal/victim trên hub.

### 1.2. Đề xuất sửa tối thiểu CHƯA làm (cần duyệt riêng)

- Gộp `victim` vào victim-portal để còn đúng 2 container (poller chạy localhost vẫn giữ session; replay từ attacker vẫn trigger TOKEN_REPLAY do khác IP). Đây là rework có kiểm thử lại đầy đủ — để follow-up.
- Password victim trong script poller là static (repo-visible) — như 2 lab trước, hardening sau.

---

## 2. THÔNG TIN ĐIỀN BÁO CÁO

### a. Định danh

- Labname: `web-attk-token-hijacking`
- Containers: `attacker` (172.26.0.3), `victim-portal` (172.26.0.2), `victim` (172.26.0.4); USER `ubuntu` cả 3
- Base image: `labtainers/labtainer.network2` (Ubuntu 20.04.2 LTS bên trong)
- Dải mạng: `LAB_NET 172.26.0.0/24`, gateway 172.26.0.1

### b. Chuỗi tấn công (đúng source, không bịa)

1. **Token Capture**: victim (script) login giữ session sống; attacker `GET /debug/sessions` (endpoint chẩn đoán bị quên, không auth) đọc JSON `{user: token}` lấy token của victim. KHÔNG cần password, KHÔNG đoán được token (random 16 bytes).
2. **Token Replay từ client khác**: attacker gửi lại token qua cookie `auth=<token>`; server tra bảng sessions thấy của victim → tưởng attacker là victim, đồng thời ghi `TOKEN_REPLAY` vì IP khác IP lúc cấp.
3. **Protected API Access**: `GET /profile` bằng token replay → private note (flag).
4. **Persistence (đặc tính)**: token còn hiệu lực cho đến khi victim logout; attacker dùng lại nhiều lần vẫn qua (đã kiểm chứng replay lặp lại).

### c. Bảng kiến trúc

| Container | Địa chỉ | Thành phần chính | Vai trò |
|---|---|---|---|
| attacker | 172.26.0.3 | `curl`, `grep`, `python3`; `instructions.txt` | Máy sinh viên: đọc token + replay |
| victim-portal | 172.26.0.2 | Flask 1.1.1 `webapp/portal.py` (:8000, token-auth + SQLite `portal.db` + `/debug/sessions`); systemd unit `victim-portal`; log `/var/log/victim-portal/portal.log` | Mục tiêu: portal + endpoint lộ token |
| victim | 172.26.0.4 | `vpoll.sh` (curl login 1 lần + poll `/profile` mỗi ~25s giữ cookie); systemd unit `vpoll` | Nhân viên mô phỏng: duy trì session sống để hijack |

### d. Bảng Result Tag (trích nguyên văn results.config)

| Tag | Container | File log | Field Type | Field ID (dòng log khớp) | Timestamp Type |
|---|---|---|---|---|---|
| `token_discovered` | victim-portal | `/var/log/victim-portal/portal.log` | CONTAINS | `DEBUG_ACCESS src=172.26.0.3` | File |
| `session_replayed` | victim-portal | `/var/log/victim-portal/portal.log` | CONTAINS | `TOKEN_REPLAY user=victim src=172.26.0.3` | File |
| `token_hijacked` | victim-portal | `/var/log/victim-portal/portal.log` | CONTAINS | `PROFILE_ACCESS user=victim src=172.26.0.3 via=replay` | File |

- `token_discovered` ↔ bước 1 (debug endpoint bị gọi từ IP attacker).
- `session_replayed` ↔ bước 2 (token của victim xuất hiện từ IP khác IP lúc cấp).
- `token_hijacked` ↔ bước 3 (profile victim phục vụ cho session replay từ IP attacker).
- Goals tương ứng: `token_ok`, `replay_ok`, `hijack_ok` (`matchany : string_equal : <tag> : answer=True`).

### e. Endpoint/API + cơ chế bí mật

- `GET /`, `GET/POST /login` (đúng → cấp token `secrets.token_hex(16)` lưu bảng `sessions`, set cookie `auth`; sai → 401 + `TOKEN_LOGIN_FAIL`), `GET /profile` (đọc cookie `auth`, tra bảng; sai/thiếu → redirect login + `PROFILE_DENIED`; khác IP lúc cấp → `TOKEN_REPLAY`, `via=replay`), `GET /debug/sessions` (trả JSON toàn bộ token đang active — LỖ HỔNG), `POST /logout` (xóa token).
- Users DB: `victim / Vict1m_Token!2026` (employee), `attacker / att4cker_Token!2026` (guest). Không có `password` nào của victim xuất hiện trong flow attacker.
- Sinh flag: `init_db()` khi DB chưa tồn tại: `"TOKEN_HIJACK_SUCCESS_" + secrets.token_hex(3)`; recreate container là mất DB → sinh mới. Giá trị mẫu thực tế: `0bc7b5` → reset → `8eb4df` → reset → `ecb828` → `0285ae` (mỗi vòng khác nhau).

### f. Dockerfile + package

- attacker: `FROM $registry/labtainer.network2` + `RUN ... curl python3 procps ...` (+ sed loại repo canonical IPv6-only).
- victim-portal: `FROM $registry/labtainer.network2` + `RUN ... python3 python3-flask sqlite3 curl procps ...`.
- victim: template gốc + `RUN ... curl procps ...` (vpoll dùng curl).
- Phiên bản đã kiểm chứng trong container: OS Ubuntu 20.04.2 LTS, Python 3.8.5, Flask 1.1.1. Framework Labtainer 3, Docker host 29.7.2.

### g. start.config + cây thư mục

```ini
GLOBAL_SETTINGS
	GRADE_CONTAINER victim-portal
	HOST_HOME_XFER seed_dir/
	LAB_MASTER_SEED web-attk-token-hijacking_master_seed_v1
	REGISTRY taamne
NETWORK LAB_NET
	MASK 172.26.0.0/24
	GATEWAY 172.26.0.1
CONTAINER victim-portal
	USER ubuntu
	LAB_NET 172.26.0.2
CONTAINER attacker
	USER ubuntu
	LAB_NET 172.26.0.3
CONTAINER victim
	USER ubuntu
	LAB_NET 172.26.0.4
```

Cây thư mục (source, đã loại build artifact):
`attacker/{_bin/fixlocal.sh, instructions.txt, _system/...}`,
`victim/{vpoll.sh, _bin/fixlocal.sh, _system/{..., etc/systemd/system/vpoll.service}}`,
`victim-portal/{webapp/portal.py, _bin/fixlocal.sh, _system/{..., etc/systemd/system/victim-portal.service}}`,
`config/{start.config, parameter.config, about.txt, keywords.txt}`,
`dockerfiles/{Dockerfile...attacker/victim-portal/victim.student}`,
`instr_config/{results.config, goals.config, pregrade.sh}`, `docs/read_first.txt`.

### h. Chuỗi lệnh người thực hành (copy chạy được)

```bash
cd ~/labtainer/labtainer-student
imodule https://github.com/Taamne/tamdtt-hijacking/raw/main/token-hijacking/imodule_web-attk-token-hijacking.tar
labtainer -q web-attk-token-hijacking
# --- trong terminal attacker ---
curl -s http://victim-portal:8000/debug/sessions   # đọc token của victim
TOK=<token-victim-vừa-thấy>
curl -s -b "auth=$TOK" http://victim-portal:8000/profile   # đọc flag
# --- chấm/đóng/làm lại (terminal host) ---
checkwork web-attk-token-hijacking
stoplab web-attk-token-hijacking
labtainer -q -r web-attk-token-hijacking
```

### i. Phân phối (ĐÃ PUSH THẬT)

- OS máy build: Omarchy 4.0.4; build ép classic (`DOCKER_BUILDKIT=0`, buildx tạo OCI index Labtainer không đọc được).
- Images (mỗi image 2 tag `:latest` + `:base_imagedce020738181`):
  `taamne/web-attk-token-hijacking.attacker.student`,
  `taamne/web-attk-token-hijacking.victim-portal.student`,
  `taamne/web-attk-token-hijacking.victim.student`
- Docker Hub: `https://hub.docker.com/u/taamne` (8 repo tổng cả 3 lab — đã verify `count: 8`).
- GitHub: `https://github.com/Taamne/tamdtt-hijacking` (branch `main`, commit `6f1de0f`).
- Tạo imodule:
  `tar -czf imodule_web-attk-token-hijacking.tar --exclude='*.tar.gz' --exclude='home_tar' --exclude='sys_tar' --exclude='*-home_tar.list' --exclude='__pycache__' web-attk-token-hijacking`
  → 17120 bytes, đã test `imodule file://` cài identical + push GitHub thật.

---

## 3. KIỂM THỬ THỰC TẾ (output nguyên văn rút gọn, chạy ngày 2026-10-13 sau căn chuẩn)

| # | Ca | Lệnh | Output rút gọn | KQ |
|---|---|---|---|---|
| 1 | Build | config-only (image đã build trước đó, rebuild attacker sau sửa instructions) | 3 image `.student` tồn tại | PASS |
| 2 | Start | `labtainer -q web-attk-token-hijacking` | `Started 3 containers, 3 completed initialization. Done.` | PASS |
| 3 | Kết nối + IP | `hostname -I` trên portal | `172.26.0.2`, service `active`, web 200 | PASS |
| 4 | Login sai | `curl -d 'username=victim&password=NOPE' .../login` | `wrong:401` | PASS |
| 5 | Acc attacker không thấy flag | login attacker → `/profile` | 0 dòng `TOKEN_HIJACK` | PASS |
| 6 | Token Capture | `curl .../debug/sessions` | `{"victim":"da18a8a576ceeb254a244ed5538dfb31"}` (mỗi vòng token khác: `2b0b...`, `e5ac...`, `03da...`, `87ce...`) | PASS |
| 7 | Token Replay | `curl -b auth=<token-victim> .../profile` | `TOKEN_HIJACK_SUCCESS_0bc7b5` (không dùng password) | PASS |
| 8 | Redo sau reset | reset → debug → replay | token mới, flag mới `8eb4df` ≠ `0bc7b5` | PASS |
| 9 | (gộp 8) persistence | replay lặp lại cùng token | vẫn qua (token còn hiệu lực) | PASS |
| 10 | Checkwork đủ bước | `checkwork` | 6 dòng toàn `Y` (`token_ok`, `replay_ok`, `hijack_ok` + 3 tag) | PASS |
| 11 | Phủ định sau reset | `labtainer -r`, `echo TOKEN_HIJACK_SUCCESS_fakecheat`, `checkwork` | 6 dòng toàn `N` | PASS |
| 12 | CHỐNG GIAN LẬN | ca 11 (echo flag giả vẫn N; token random 16 bytes không đoán/giả được vì server chỉ nhận token do chính nó cấp) | toàn `N` | PASS |
| 13 | Redo + checkwork | attack lại sau reset | `checkwork` toàn `Y` | PASS |
| 14 | Sinh viên sạch (pull hub) | xóa image local → pull `taamne/` (3×`Downloaded`) → replay → flag | **CHƯA CHẠY lại sau đợt sửa** (lần gần nhất PASS trước sửa: pull 3 image + replay ra flag + `checkwork` toàn `Y`; image chức năng không đổi sau sửa, chỉ khác text hướng dẫn trong attacker — đã rebuild+repush attacker và verify local) | CHƯA CHẠY (lý do rõ) |
| 15 | stoplab | `stoplab` + `docker ps` | trống | PASS |
| + | Sống sau checkwork | `systemctl is-active` + curl sau checkwork | `active`, 200 (systemd unit từ đầu) | PASS |

---

## 4. DANH SÁCH ẢNH CHỤP CHO BÁO CÁO

1. `config/start.config` (khối LAB_NET + 3 CONTAINER + REGISTRY taamne).
2. `instr_config/results.config` (3 rule; mở bằng text editor — labedit GUI chưa build trên máy dev, nội dung tương đương).
3. 3 Dockerfile (dòng FROM network2 + dòng apt packages).
4. `imodule <url-github>` + `labtainer` start thành công (3 containers Done).
5. `curl /debug/sessions` hiện JSON có token victim.
6. `curl -b auth=<token> /profile` hiện flag.
7. `checkwork` toàn Y (6 dòng).
8. Sau reset + echo flag giả: `checkwork` toàn N.
9. Docker Hub `taamne/` hiện 3 repo token + GitHub hiện `imodule_*.tar`.

---

## 5. ĐIỂM CÒN THIẾU / CHƯA XÁC MINH (trung thực)

1. **3 container vs chuẩn 2**: giữ nguyên có lý do; phương án gộp victim vào portal (poller localhost) để follow-up — cần duyệt trước khi làm vì đụng code + rebuild + republish.
2. Password victim trong script `vpoll.sh` là static (repo-visible) — như 2 lab trước, hardening sau.
3. Pull-flow từ hub sau đợt sửa IP: CHƯA CHẠY lại (pre-fix PASS; delta chỉ là text).
4. Không chạy đồng thời 2 lab (cả 3 lab giờ cùng tên network `LAB_NET` + subnet — xung đột đã kiểm chứng thực tế khi email còn sống làm token không start được) — sinh viên chạy từng lab một; Lab 1 ngoài phạm vi đợt rà này.
5. `labedit` GUI chưa build (dùng CLI + file trực tiếp).
