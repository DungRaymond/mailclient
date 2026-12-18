# Gaia Mail — Kiến trúc, Quy luật & Ràng buộc Dự án

## 1. Tổng quan & Ngăn xếp
- **Ứng dụng:** Webmail cá nhân 1 người dùng (**Gaia Mail**), triển khai trên **Vercel** (`gaiamail.vercel.app`) và chạy local qua `npm start` (`http://127.0.0.1:3000`).
- **Backend:** Node.js + Express (`server.js`), lớp mirror/cache Neon Postgres (`db.js`, `@neondatabase/serverless`), IMAP qua `imapflow`, phân tích MIME qua `mailparser`, gửi SMTP (cổng `465` TLS) & dựng MIME thô qua `nodemailer`, làm sạch HTML qua `generated/sanitize-html.cjs` (build từ `scripts/build-sanitize-html.cjs` bằng `esbuild`).
- **Frontend:** 1 file HTML/CSS/JS thuần (`index.html`), không framework, không bundler phía client.
- **Biến môi trường:** `EMAIL_ID`, `PRIVATE_EMAIL_PW`, `EMAIL_LOGIN_PIN` (8–16 chữ số), `MAIL_HOST` (mặc định `mail.gaiacosmetics.vn`), `DATABASE_URL` / `POSTGRES_URL` (tùy chọn, dùng cho Neon Postgres; nếu thiếu sẽ tự fallback chạy trực tiếp qua IMAP), `NODE_ENV` / `VERCEL` / `VERCEL_ENV`.

---

## 2. Quy luật & Bất biến Kiến trúc (Invariants)

### A. Xác thực, Session & Bảo mật HTTP
- **Session stateless trên serverless:** Token dạng `v1.<nonce>.<expiry>.<hmac>` ký bằng `sessionKey` (`scryptSync` từ `[creds.pass, loginPin]`), lưu trong cookie `HttpOnly; SameSite=Strict` (`__Host-mail_session` ở production/Vercel).
- **Chống CSRF:** Middleware `/api` kiểm tra `Sec-Fetch-Site` (chặn `cross-site` / `same-site`) và `Origin` (`matchesOrigin`) trước khi xử lý bất kỳ request nào.
- **Giới hạn multi-worker trên Vercel:** `failedLogins` và `revokedSessions` nằm trong RAM của từng worker; không dựa vào chúng như trạng thái chia sẻ toàn cục giữa các container.
- **Bảo mật log:** Tuyệt đối **không** log mật khẩu, mã PIN, `sessionKey`, `sentCopyKey`, nội dung thư, tiêu đề hay địa chỉ email vào `console.error` / `console.log`.

### B. Kết nối IMAP (`server.js`)
- **Luân phiên cổng `143` (STARTTLS) / `993` (TLS):**
  - Máy chủ `mail.gaiacosmetics.vn` có thể đổi cổng IMAP giữa `143` và `993`, cổng còn lại drop gói âm thầm.
  - `connectBestImap` dùng cơ chế Happy Eyeballs: thử `preferredImapPort` trước; nếu sau `IMAP_FALLBACK_DELAY` (`1_500` ms) chưa xong (hoặc cổng chính lỗi ngay như `ECONNREFUSED`), mở song song kết nối tới cổng còn lại. Cổng nào thắng sẽ cập nhật `preferredImapPort`.
  - **Không** đảo `preferredImapPort` trong sự kiện `close`/`error` của client đã kết nối (`discardIfCurrent` chỉ đặt `imap = null`), tránh nhảy sang cổng chết khi Dovecot đóng kết nối rỗi.
  - Khi gặp `authenticationFailed`, dừng ngay lập tức và không thử lại cổng kia.
- **Phát hiện socket chết ngầm (`probeImapAlive`):**
  - Trước khi tái sử dụng `imap` đã rỗi quá `IMAP_IDLE_PROBE_MS` (`15_000` ms) và không có tác vụ IMAP đang chạy (`imapActiveOps === 0`), `connectForCurrentCredentials()` gửi `NOOP` với timeout `IMAP_PROBE_TIMEOUT` (`2_500` ms). Nếu thất bại, hủy kết nối cũ (`discardImap`) và kết nối mới ngay — tránh treo `20` giây chờ `socketTimeout`.
- **Khóa mailbox & Chuẩn hóa thư mục:**
  - Mọi lệnh `getMailboxLock` đều phải truyền `{ acquireTimeout: MAILBOX_LOCK_TIMEOUT }` (`8_000` ms) để tránh treo vô hạn.
  - Tên thư mục đầu vào trên `/api/list`, `/api/message`, `/api/delete` phải kiểm tra chuỗi không rỗng và chuẩn hóa qua `folderKey()` (`inbox` -> `INBOX`).
- **Quy tắc retry (`withImap`):**
  - Chỉ tự động reconnect + retry 1 lần khi `{ retry: true }`, kết nối trước đó là kết nối tái sử dụng (`reused === true`) và lỗi thuộc `RETRYABLE_IMAP_ERRORS` / `!client.usable`.
  - Áp dụng `{ retry: true }` cho thao tác idempotent (`/api/folders`, `/api/list`, `/api/message`). **Không** bật cho `/api/delete`.

### C. Gửi thư & Lưu bền vững vào `Đã gửi` (`/api/send` + `/api/save-sent`)
- **Định danh & Chống trùng:**
  - Mỗi lần bấm gửi trên `/api/send` tạo `messageId` cố định (`<uuid@host>`) và `date` ISO cố định.
  - `POST /api/save-sent` **bắt buộc** giữ mailbox lock trên `Đã gửi` và chạy `UID SEARCH HEADER MESSAGE-ID <messageId>` trước khi `APPEND` (với cờ `\Seen` và đúng `date` lúc gửi). Nếu đã tồn tại, trả về `{ ok: true, saved: true, alreadySaved: true }` mà không `APPEND` lần hai.
- **Ký HMAC (`sentCopyKey`):**
  - `sentCopyKey` dẫn xuất từ `creds.pass` (không dùng `loginPin` để bản sao chờ lưu không bị hỏng khi đổi PIN).
  - **Chỉ ký trên payload chuẩn hóa** (`messageId`, `date`, `to`, `subject`, `body`, `attachments` với `filename` đã `trim()`), **tuyệt đối không ký trên buffer MIME do `nodemailer` dựng** vì mỗi lần build multipart sẽ sinh boundary ngẫu nhiên khác nhau.
- **Giới hạn thời gian inline trên Vercel:**
  - `/api/send` chạy `saveMessageToSent` với soft deadline `SAVE_SENT_INLINE_DEADLINE_MS` (`6_000` ms) và chỉ retry inline 1 lần nếu còn dưới `SAVE_SENT_INLINE_BUDGET_MS` (`3_500` ms). Nếu quá hạn hoặc lỗi, trả `{ ok: true, saved: false, reason, pendingCopy }` để client đảm nhận retry dài hạn.
- **Hàng đợi `localStorage` phía client (`index.html`):**
  - Dùng key riêng `gaia-mail:pending-sent:v1:${cacheId}`, **tách biệt hoàn toàn** với `gaia-mail:metadata:v1:${cacheId}`.
  - Nút **"Xóa bộ nhớ đệm trên máy"** (`#clear-device-cache`) và hàm hết phiên (`expireLogin`) **không bao giờ được xóa** `pendingSentKey`.
  - Lưu payload cấu trúc gốc (`to`, `subject`, `body`, `attachments` base64) thay vì MIME thô base64 để tránh đội dung lượng vượt `4.5 MB` (Vercel) / `5 MiB` (iOS Safari `localStorage`).
  - Khi gặp `QuotaExceededError`, tự dọn metadata cache để nhường chỗ; nếu vẫn tràn, giữ các bản sao đã persist trước đó và giữ bản sao mới trong RAM (`persisted: false`) kèm cảnh báo ở `#notice`, `#logout` và `beforeunload`.
  - Retry vô hạn với backoff có trần: `5s -> 10s -> 20s -> 30s -> 60s -> 120s`, đồng bộ đa tab qua `navigator.locks` + sự kiện `storage`, và tự đánh thức lại khi `online`, `visibilitychange`, `showMailbox` (trì hoãn `1.5s` để nhường lock cho `folders()`/`load()`), `#refresh-list`, hoặc nút **"Thử lưu ngay"**.

### D. Bộ nhớ đệm, Đọc thư & Giao diện (`index.html`)
- **Stale-while-revalidate cho danh sách thư:**
  - Sau khi gửi hoặc xóa thư, dùng `markEntryStale(key)` (đặt `savedAt = Date.now() - listMaxAge - 1`, **không** đặt `0` để tránh vượt `deviceMaxAge = 7 ngày` và bị `cachedEntry()` xóa mất). Nhờ đó UI hiển thị ngay danh sách cache rồi âm thầm làm mới ở nền.
  - Chỉ dùng `forgetEntry(key)` khi gặp lỗi mất đồng bộ `409` (`UIDVALIDITY` đổi) hoặc `404`.
  - `keepCachedOlder` giữ lại các trang thư cũ đã phân trang ngay cả khi `total` tăng lên do có thư mới ở đầu danh sách (`delta >= 0`).
  - Tìm kiếm & lọc (`/api/list`): hỗ trợ `account` (IMAP `OR FROM <account> TO <account>`), `subject` (`SUBJECT`), và lọc ngày (`dateFrom`/`dateTo`); khi đang lọc hoặc tìm kiếm, **không** ghi đè cache danh sách thư mục vào `localStorage`.
- **Lớp mirror & delta-sync trên Neon Postgres (`db.js`):**
  - Khi có `DATABASE_URL` / `POSTGRES_URL`, `db.js` tự khởi tạo 2 bảng `mail_folders` và `mail_messages` (idempotent qua `ensureSchema()`, có cột `id BIGSERIAL` duy nhất kèm `UNIQUE INDEX` và `PRIMARY KEY (account_id, folder, uid_validity, uid)`) và dùng `sql.query(text, params)` với `@neondatabase/serverless`.
  - Mọi truy vấn `/api/folders`, `/api/list`, `/api/message` đọc từ Neon trước; `GET /api/list` trả kèm `id` của từng dòng và `GET /api/message?id=<id>` truy vấn thẳng 1 câu SQL theo `id` (tự fallback kéo 1 lần từ IMAP theo `folder`/`uid` của dòng đó nếu `body_cached = FALSE`). Nếu DB lỗi hoặc chưa cấu hình biến môi trường, `safeDb()` ghi log an toàn và tự fallback sang IMAP trực tiếp.
  - `upsertEnvelopes` tuyệt đối **không** ghi đè `body_cached`, `html`, `text_body`, `attachments` đã cache; `saveMessageBody` lưu đầy đủ nội dung văn bản (`MAX_DB_BODY_BYTES = 1_500_000`; nếu HTML vượt trần thì vẫn giữ `text_body` để không bị `dbHit=0` vĩnh viễn).
  - Bấm Làm mới (`refresh=1` trên `GET /api/list`) sẽ gọi `resetUncachedBodyAttempts()` để đưa các thư từng bị đánh dấu `body_attempted = TRUE` quay lại hàng đợi backfill.
  - Luôn nhả `getMailboxLock` IMAP trước khi ghi vào Neon. Khi `syncFolderFromImap` chạy delta-sync (`uid > maxUid`), luôn lọc lại `uid > maxUid` sau `c.search` (do đặc thù RFC 3501) và đối chiếu cửa sổ `SYNC_RECENT_WINDOW` (`60` thư gần nhất) để dọn thư đã xóa và đồng bộ cờ `\Seen`.
  - `POST /api/sync` đồng bộ tăng dần ở nền khi client nhận `source: 'db'` có `syncedAt` cũ hơn `listMaxAge` (`60s`); bấm Làm mới (`refresh=1`) ép đồng bộ trực tiếp từ IMAP.
  - **Backfill tự động ở nền (`backfillOlderEnvelopes` + `syncBodiesBatch`):** Khi người dùng đang mở app ở chế độ mặc định (không lọc/tìm), client tự lặp `POST /api/sync` `{ backfillEnvelopes: true, syncBodies: true, skipDelta: true }` mỗi `1.5s` để kéo dần toàn bộ thư cũ (`200` envelope/lô) và nội dung thư (`8` thư/lô, ưu tiên thư mới nhất, bỏ qua/đánh dấu `body_attempted = TRUE` cho thư phần hiển thị > 2 MB) lên Neon. Khi người dùng thao tác (`openMessage`, `load`, `loadOlder`, gửi thư), `cancelBackfill()` hủy ngay để không tranh khóa IMAP.
- **Cache nội dung thư 2 tầng phía client (L1 RAM + L2 IndexedDB):**
  - **L1:** `messageBodyCache` (LRU tối đa `30` thư trong RAM, key `${folder}\0${uidValidity}\0${uid}`).
  - **L2:** IndexedDB `gaia-mail-bodies-v1` (tối đa `100` thư/tài khoản, TTL `deviceMaxAge = 7 ngày`), tách biệt hoàn toàn với `localStorage` để không tranh dung lượng của `pendingSent`.
  - Khi người dùng mở thư trúng L1/L2 (hoặc đọc từ Neon qua `GET /api/message?id=<id>`) mà thư đó đang chưa đọc (`!previewRow.seen` hoặc `needsImapSeen`), client mở ngay lập tức và gọi `POST /api/seen` ở nền để đánh dấu `\Seen`.
  - **Tải nội dung nhẹ, bỏ base64 & tải đính kèm theo yêu cầu (`server.js` + `index.html`):**
    - `inspectBodyStructure` duyệt đệ quy cây MIME để chỉ tải phần lá `text/html` / `text/plain` (`fetchMode: 'body_part'`), bỏ qua mọi tệp đính kèm (kể cả `.txt`, `.csv`, `.pdf`, `message/rfc822`, ảnh `cid:` lớn) và trả danh sách `{ part, filename, type, size }`. Thư chỉ có đính kèm không có thân văn bản trả `fetchMode: 'attachments_only'` mà không tải thêm byte nào.
    - `buildMailHtmlOptions` và `stripBase64FromText` loại bỏ toàn bộ byte ảnh base64 (`data:image/...`) và `cid:` khỏi DB: ảnh `cid:` trở thành `<img data-img-ref="part:<part>" class="mail-img">`, ảnh base64 raster hợp lệ trở thành `<img data-img-ref="inline:<idx>" class="mail-img">` (và làm ấm `inlineImagesCache` tối đa 5 thư / TTL 2 phút), ảnh không hợp lệ/SVG trở thành `<span class="img-placeholder">`.
    - `GET /api/img?t=<token>` (gắn **trước** middleware CSRF để `<iframe srcdoc>` sandbox origin `null` tải ảnh trực tiếp) xác thực token HMAC `imgTokenKey` (TTL 15 phút), chỉ phục vụ ảnh raster an toàn (`SAFE_IMAGE_TYPES`, giới hạn `10 MB`) với `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cross-Origin-Resource-Policy: cross-origin`; `POST /api/img-tokens` cấp lại token khi mở thư từ cache L2/Neon. Client nạp token vào `src` với `loading="lazy" decoding="async"` để từng khung ảnh tự hiện dần trong nền.
    - `GET /api/attachment` stream tệp đính kèm từ IMAP (`client.download`, giới hạn `20 MB`) về thiết bị với `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox` và ép `application/octet-stream` cho HTML/SVG/JS; thanh đính kèm `.attachments-bar` ở `#read` dựng bằng `createElement` + `textContent`.
- **Timeout tương thích iOS Safari:**
  - Mọi `AbortController` có timeout (`load`, `loadOlder`, `openMessage`) phải gắn cờ `timedOut = true` trước khi `abort()`, tránh việc iOS Safari ném `AbortError` làm mất thông báo lỗi và kẹt UI ở trạng thái `"Đang tải..."`.
- **Hiển thị & Giao diện E-Ink / Paper:**
  - Giao diện sử dụng phong cách **E-Ink / Paper** đơn sắc độ tương phản cao (`--paper: #FDFBF7`, `--paper-alt: #F5F5F5`, `--ink: #1A1A1A`, `--ink-soft: #4A4A4A`, `--highlight: #E8E4DC`), nền hạt giấy `opacity="0.025"`, font `"Helvetica Neue", Helvetica, Arial, sans-serif`, không animation/transition (`transition: none; animation: none`).
  - Màu `--highlight` (`#E8E4DC`) chỉ dùng làm nền/viền nhấn dịu mắt với chữ `#1A1A1A` (tương phản WCAG AA), không dùng làm màu chữ.
  - Trong thư mục `Đã gửi` (`isSentFolder`), hiển thị `Đến: <người nhận>` thay vì tên người gửi.
  - Nội dung HTML được lọc qua `sanitize-html` ở server và render trong `<iframe sandbox="allow-popups allow-popups-to-escape-sandbox">` với CSP `default-src 'none'; img-src https: data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`.
  - Luôn bọc dữ liệu động bằng `esc()` khi nội suy HTML; với `#notice`, dựng DOM bằng `document.createElement` + `textContent` (không dùng `innerHTML`).
  - `api()` ánh xạ phản hồi lỗi không phải JSON có status `502`/`503`/`504` sang thông báo `'Máy chủ thư phản hồi quá chậm. Hãy thử lại.'` (và các lỗi `>= 500` khác sang thông báo kèm mã trạng thái).
  - Giữ `#side #logout { margin-top: auto }` để nút Đăng xuất luôn nằm cuối thanh bên.
- **Đo hiệu năng & Nhật ký tải (`server.js` + `index.html`):**
  - Server phát `[perf]` JSON log (Vercel Logs), HTTP header `Server-Timing` (khi `res.set` tồn tại) và trường `_timing` tùy chọn trên `GET /api/message`, `GET /api/list`, `POST /api/sync` (đo `coldStart`, `dbHit`, `dbLookupMs`/`dbQueryMs`/`dbMetaMs`, `imapConnectMs`, `imapPort`, `imapReused`, `imapRetried`, `imapLockMs`, `imapPreviewMs`, `imapBodyMs`, `fetchMode`, `rawBytes`, `messageSize`, `parseMs`, `dbSaveMs`, `totalMs`). **Không** thêm `_timing` vào `/api/send` hoặc `/api/save-sent`.
  - Client giữ ring buffer `perfLogs` (tối đa `40` mục trong RAM, xóa khi `expireLogin`), ghi `console.info('[GaiaMail perf]', ...)` và hiển thị trong hộp thoại E-Ink `<dialog id="perf-dlg">` mở từ nút **"Nhật ký tải"** (`#open-perf-log`), có nút Sao chép / Xóa / Đóng. Client luôn tách `_timing` ra trước khi lưu cache L1/L2/`localStorage`, dựng `#perf-log-list` bằng `document.createElement` + `textContent` (không `innerHTML`).
  - **Quy tắc bảo mật log:** Tuyệt đối **không** ghi thông tin đăng nhập, mã PIN, `DATABASE_URL`, tiêu đề thư, nội dung thư, tên tệp đính kèm hay địa chỉ email (`from`/`to`) vào `[perf]`, `Server-Timing` hoặc `perfLogs`.

---

## 3. Checklist kiểm tra trước khi commit / deploy
1. Chạy `node --check db.js`, `node --check server.js` và kiểm tra cú pháp `<script>` trong `index.html`.
2. Chạy `npm run build` để đảm bảo `generated/sanitize-html.cjs` build sạch.
3. Kiểm tra không còn file tạm/test thừa trong thư mục gốc repo (`git status`).
4. Đảm bảo không làm lộ thông tin nhạy cảm trong log server hay thông báo lỗi client.
