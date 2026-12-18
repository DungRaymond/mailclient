# Nhật ký Dự án & Báo cáo Audit — Gaia Mail

## 1. Lịch sử thay đổi chính (theo Git & quá trình phát triển)
- `8ad9956` — Giao diện Gaia Mail ban đầu và tối ưu hiệu năng IMAP cơ bản.
- `5073a6e` — Thêm đăng nhập mã PIN, lưu thư vào `Đã gửi` và cấu hình build cho Vercel.
- `f654a8c` — Thêm bộ nhớ đệm metadata trên thiết bị (`localStorage`, `deviceMaxAge` 7 ngày) và phân trang tải thư cũ hơn (`loadOlder`).
- `729035e` — Ký session không trạng thái (`scryptSync` + HMAC) hoạt động đồng nhất giữa nhiều worker Vercel.
- `df4d199` — Thêm bộ lọc danh sách thư theo ngày gửi (`dateFrom` / `dateTo`).
- `e79186e`, `a60c5aa`, `b958ce8`, `38b01d7`, `3b89c3d` — Cải thiện trình đọc thư trên mobile, thu gọn danh sách đính kèm, đặt timeout và nút thử lại khi mở thư, tối ưu `detachableParts` (chỉ tải phần hiển thị + header MIME thay vì tải cả tệp đính kèm lớn), và hỗ trợ gửi tệp đính kèm (tối đa 10 tệp / 3 MB).
- `829f443` — Chuyển kết nối IMAP sang cổng `143` (`STARTTLS`).
- `4c290ce` —
  - Xử lý máy chủ email luân phiên cổng IMAP `143` / `993` bằng kết nối song song có độ trễ (`Happy Eyeballs` 1.5s), bỏ lỗi đảo cổng khi đóng kết nối rỗi, thêm retry kết nối cũ bị đứt ngầm.
  - Thêm cơ chế lưu bền vững bản sao thư đã gửi: `Message-ID` & `Date` cố định, chữ ký HMAC `sentCopyKey`, `POST /api/save-sent` chống trùng qua `UID SEARCH HEADER MESSAGE-ID`, hàng đợi `localStorage` tách biệt (`gaia-mail:pending-sent:v1:*`) và tự động thử lưu lại vô hạn.
  - Đưa nút `#logout` xuống cuối sidebar (`#side #logout { margin-top: auto }`).

---

## 2. Báo cáo Audit: Mục `Đã gửi` & Toàn bộ Dự án (2026-12-18)

### Các vấn đề phát hiện ở mục `Đã gửi` và luồng tải/mở thư (đã khắc phục)
1. **Xóa trắng cache mục `Đã gửi` mỗi khi gửi hoặc xóa thư (`index.html`):**
   - *Nguyên nhân:* `#cf.onsubmit`, `flushPendingSent` và `deleteCurrent` gọi `forgetEntry(listCacheKey(sentFolder))`, xóa sạch danh sách đã cache trong `localStorage` và `deviceEntries`. Lần mở `Đã gửi` tiếp theo bị mất cache hoàn toàn và phải chờ fetch lại từ đầu.
   - *Khắc phục:* Thay bằng `markEntryStale(key)` (đặt `savedAt = Date.now() - listMaxAge - 1`) để hiển thị ngay cache cũ và âm thầm làm mới ở nền; đồng thời cập nhật `keepCachedOlder` tính `delta = result.total - previous.total` để giữ lại các trang thư cũ đã tải trước đó khi có thư mới được thêm vào đầu `Đã gửi`.
2. **Socket IMAP chết ngầm gây treo đủ `20` giây (`server.js`):**
   - *Nguyên nhân:* `connectForCurrentCredentials()` tin vào `imap.usable` mà không kiểm tra socket còn sống sau thời gian rỗi trên serverless/NAT; khi socket bị đóng ngầm ở phía server, lệnh `list`/`fetch` đầu tiên phải chờ đủ `socketTimeout = 20_000` ms mới lỗi.
   - *Khắc phục:* Thêm `probeImapAlive(client)` (`NOOP` với timeout `2_500` ms) khi kết nối rỗi quá `15_000` ms (`IMAP_IDLE_PROBE_MS`), theo dõi `imapActiveOps` để không probe khi đang có lệnh chạy song song.
3. **Danh sách `Đã gửi` hiển thị người gửi (chính mình) thay vì người nhận (`server.js` & `index.html`):**
   - *Nguyên nhân:* `readList` chỉ trả về `from`, không trả về `to`.
   - *Khắc phục:* Bổ sung `to: fmtAddr(message.envelope?.to)` trong `readList` và hiển thị `Đến: ...` ở `messageRows` khi đang xem thư mục `Đã gửi` (`isSentFolder`).
4. **Lỗi "không tải được thư" trên iOS Safari khi timeout và khi thiếu `folder` / `flags` (`index.html` & `server.js`):**
   - *Nguyên nhân:*
     - `load()` và `loadOlder()` không có client-side `AbortController` timeout, có thể treo vô hạn nếu kết nối bị nghẽn.
     - `openMessage()` có `messageTimeout` `30s`, nhưng trên iOS Safari `controller.abort(DOMException('...', 'TimeoutError'))` vẫn ném `error.name === 'AbortError'`, khiến nhánh `catch` bỏ qua lỗi và kẹt vĩnh viễn ở màn hình `"Đang mở thư…"`.
     - `/api/message` và `/api/delete` không kiểm tra/chuẩn hóa `folder` (`folderKey`), và `/api/delete` + `readList` thiếu `acquireTimeout` trên `getMailboxLock`.
     - `readMessageContent` chỉ nhận preview nếu `source.length === message.size`, nên nếu server báo `RFC822.SIZE` lệch vài byte sẽ ép tải lại toàn bộ thư qua `source: true`.
   - *Khắc phục:*
     - Thêm `listTimeout` (`25_000` ms) cho `load`/`loadOlder` và cờ `timedOut = true` cho cả `load`, `loadOlder`, `openMessage` để hiển thị thông báo timeout rõ ràng kèm nút thử lại trên mọi trình duyệt kể cả iOS Safari.
     - Kiểm tra `folder` bắt buộc, chuẩn hóa `folderKey(folder)`, và truyền `{ acquireTimeout: MAILBOX_LOCK_TIMEOUT }` cho mọi `getMailboxLock`.
     - Trong `readMessageContent`, chấp nhận preview khi `message.source.length === message.size || message.source.length < messagePreviewBytes`.
     - Guard `!Number.isSafeInteger(message.uid)` và `message.flags?.has('\\Seen')` trong `readList`.
5. **Mở lại thư vừa xem vẫn phải gọi IMAP lại & tranh chấp lock lúc đăng nhập (`index.html`):**
   - *Khắc phục:* Thêm `messageBodyCache` (LRU tối đa `20` thư trong RAM) để mở lại thư tức thì mà không làm phình `localStorage`; đổi `flushPendingSent(false)` trong `showMailbox` thành `schedulePendingFlush(1_500)` để tránh tranh lock IMAP với `folders()`/`load()` ngay lúc vừa đăng nhập.
6. **Thiếu log chẩn đoán cho các API đọc/xóa (`server.js`):**
   - *Khắc phục:* Bổ sung `console.error` an toàn (chỉ ghi `method`, `path`, `code`, `responseStatus`, `serverResponseCode`, `message`) trong `wrap()`.

### Bổ sung sau audit lại (2026-12-18)
- **Xóa thư khỏi cache danh sách ngay lập tức (`index.html`):** `deleteCurrent()` lọc bỏ thư vừa xóa khỏi `cachedEntry(listCacheKey(target.folder))` (giảm `total` nếu có trong cache) và đặt `savedAt = Date.now() - listMaxAge - 1`, tránh việc thư vừa xóa hiện thoáng qua khi mở lại thư mục.
- **Thông báo rõ ràng cho lỗi nền tảng không phải JSON (`index.html`):** `api()` hiển thị `'Máy chủ thư phản hồi quá chậm. Hãy thử lại.'` khi nhận `502`/`503`/`504` dạng HTML (như trang lỗi gateway/timeout của Vercel) và thông báo kèm mã lỗi cho các HTTP `>= 500` khác.
- **Không thêm `vercel.json`:** Chủ động không tạo `vercel.json` vì dự án đang triển khai Express zero-config (`server.js` gọi `app.listen`) và chưa biết cấu hình project trên Vercel — nếu khai báo `functions` glob không khớp, Vercel sẽ fail build. Nếu thực tế gặp lỗi 504, nên kiểm tra duration/logs và tăng `maxDuration` trực tiếp trên Vercel Dashboard.

---

### Tối ưu mở thư tức thì & Giao diện E-Ink / Paper (2026-12-18)
- **Cache nội dung thư L2 trên IndexedDB (`gaia-mail-bodies-v1`):** Lưu tối đa `100` thư đã tải/prefetch theo tài khoản (TTL 7 ngày), tách biệt khỏi `localStorage` để không tranh dung lượng của hàng đợi `pendingSent`. Khi mở thư đã có trong L1 (RAM, tối đa `30` thư) hoặc L2 (IndexedDB), trình đọc hiển thị ngay lập tức mà không cần gọi lên Vercel.
- **Tải trước theo lô ở nền (`POST /api/prefetch` & `POST /api/seen`):** Sau khi hiển thị danh sách thư `600` ms, client âm thầm tải trước tối đa `5` thư đầu chưa có trong cache bằng 1 lệnh IMAP `fetch` duy nhất (không gắn `\Seen`, không tải nguyên thư khổng lồ). Nếu mở thư chưa đọc từ cache, client gọi `POST /api/seen` ở nền.
- **Mở rộng `detachableParts` & Skeleton tiêu đề tức thì:** Cho phép tách tệp đính kèm không phải `text/*`/`message/*`/`cid:` kể cả khi mang `disposition: 'inline'` (không có `file.id`), đồng thời hiển thị ngay tiêu đề/người gửi/ngày từ danh sách trong lúc chờ tải nội dung nếu chưa có trong cache.
- **Giao diện E-Ink / Paper:** Chuyển toàn bộ giao diện chính và khung đọc `<iframe srcdoc>` sang phong cách giấy/E-Ink (`#FDFBF7`, `#F5F5F5`, `#1A1A1A`, `#4A4A4A`, `#FFFF00`), nền hạt giấy `0.025`, font serif `Georgia`, bỏ toàn bộ transition/animation và giữ nguyên bố cục, khả năng truy cập WCAG AA và `prefers-reduced-motion`.

### Tìm kiếm thư theo tài khoản & tiêu đề + tinh chỉnh E-Ink (2026-12-18)
- **Tìm kiếm IMAP (`server.js`, `index.html`):** Bổ sung ô tìm kiếm theo tài khoản (`OR FROM/TO`) và tên tiêu đề (`SUBJECT`) trên `/api/list` (`parseSearchTerm`, `buildSearchCriteria`), kết hợp được với bộ lọc ngày và phân trang `loadOlder` mà không ghi đè cache danh sách mặc định.
- **Tinh chỉnh E-Ink:** Chuyển font sang `"Helvetica Neue", Helvetica, Arial, sans-serif` và đổi `--highlight` sang `#E8E4DC` dịu mắt hơn.

### Tích hợp Neon Postgres Mirror & Delta-Sync (2026-12-18)
- **Tầng DB (`db.js`, `@neondatabase/serverless`):** Thêm 2 bảng `mail_folders` và `mail_messages` (tự tạo qua `ensureSchema()`), hỗ trợ đọc danh sách, tìm kiếm `ILIKE`, đọc/ghi nội dung HTML đã làm sạch (`<= 1 MB`/thư), cập nhật cờ `\Seen`, xóa thư và đối chiếu cửa sổ gần nhất (`reconcileRecentWindow`).
- **Tích hợp `server.js` & `index.html`:** `/api/folders`, `/api/list`, `/api/message` và `/api/prefetch` ưu tiên đọc từ Neon (không chờ IMAP); thêm `POST /api/sync` để client đồng bộ tăng dần ở nền khi dữ liệu cũ hơn `60s` (`listMaxAge`), đồng thời giữ nguyên fallback sang IMAP nếu DB chưa cấu hình hoặc lỗi tạm thời.
- **Backfill tự động toàn bộ thư cũ & nội dung (`db.js`, `server.js`, `index.html`):** Thêm cột `body_attempted` (tự `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`), `backfillOlderEnvelopes` (`200` thư/lô) và `syncBodiesBatch` (`8` thư/lô với ngân sách `4s`). Trình duyệt tự động lặp `POST /api/sync` ở nền (hủy ngay khi người dùng bấm mở thư/tải danh sách) cho tới khi toàn bộ thư cũ và nội dung hợp lệ đều nằm trên Neon.
- **Đọc thư trực tiếp theo `id` trên Neon & bỏ `POST /api/prefetch` (`db.js`, `server.js`, `index.html`):** Thêm cột `id BIGSERIAL` (kèm `UNIQUE INDEX`) cho `mail_messages`, trả kèm `id` trong `GET /api/list`, đổi client sang gọi `GET /api/message?id=<id>` (1 câu SQL trên Neon, tự fallback IMAP 1 lần nếu `body_cached = FALSE`), và gỡ bỏ `POST /api/prefetch` để không tranh chấp khóa IMAP với thao tác người dùng và backfill.
- **Đo hiệu năng & Nhật ký tải (`server.js`, `index.html`):** Thêm `[perf]` JSON log + HTTP `Server-Timing` + `_timing` chi tiết từng chặng (Neon DB, kết nối/khóa/fetch IMAP, `fetchMode`, `coldStart`, parse/save) trên `/api/message`, `/api/list`, `/api/sync`, cùng hộp thoại **"Nhật ký tải"** (`#perf-dlg`) ngay trong app (hỗ trợ xem & sao chép log trên iPhone Safari mà không lộ tiêu đề/nội dung/địa chỉ thư).
- **Tối ưu lưu text nhẹ, bỏ ảnh base64 & tải đính kèm theo yêu cầu (`db.js`, `server.js`, `index.html`):** Thay `detachableParts` bằng `inspectBodyStructure` đệ quy để chỉ tải phần lá `text/html` / `text/plain` (bỏ qua mọi tệp đính kèm kể cả tệp văn bản/ảnh `cid:` nặng khi xem/backfill), loại bỏ ảnh `data:image/...` base64 & `cid:` thay bằng khung trống `.img-placeholder`, lazy-load ảnh `https:`, nâng `MAX_DB_BODY_BYTES` lên `1.5 MB` (fallback giữ `text_body` nếu HTML quá lớn), reset `body_attempted` khi Làm mới, và thêm `GET /api/attachment` stream tệp đính kèm về thiết bị khi người dùng bấm **Tải về**.
- **Tự động nạp ảnh nền (`cid:` & base64 inline) không lưu DB (`db.js`, `server.js`, `index.html`):** Chuyển ảnh `cid:` và `data:image/...` trong HTML thành `data-img-ref="part:..."` / `data-img-ref="inline:..."` kèm token HMAC `imgTokenKey` (TTL 15 phút), bổ sung `GET /api/img` (gắn trước CSRF để `<iframe srcdoc>` tải trực tiếp với `Cross-Origin-Resource-Policy: cross-origin`, chỉ nhận raster an toàn, gộp request qua `inlineImagesCache`) và `POST /api/img-tokens` để mọi khung ảnh tự hiện dần trong nền mà Neon DB vẫn hoàn toàn không chứa byte ảnh.

---

### Các điểm hạn chế đã biết (Backlog / Lưu ý)
- **Hai mục "Thư rác" trên giao diện:** Nếu mail server có cả `Junk` và `spam`, `label` trong `index.html` hiện ánh xạ cả hai thành `'Thư rác'` (chức năng vẫn đúng theo đường dẫn thật `data-f`).
- **Rate-limit & thu hồi session đa worker:** `failedLogins` và `revokedSessions` lưu trong RAM từng worker Vercel; nếu có nhiều instance chạy song song, mỗi instance đếm độc lập.
- **Tài nguyên `localStorage` cho tệp đính kèm lớn khi offline:** `localStorage` thường giới hạn ~5 MiB trên mobile; nếu người dùng gửi liên tiếp nhiều thư có tệp đính kèm ~3 MB khi mất kết nối IMAP, các thư sau có thể phải giữ tạm trong RAM của tab (`persisted: false`) cho đến khi đồng bộ xong (nếu cần lưu offline nhiều thư đính kèm lớn hơn sau này có thể cân nhắc chuyển hàng đợi sang IndexedDB).
- **Trình đọc thư cấu trúc `multipart/mixed` đặc biệt:** `detachableParts` tách phần hiển thị đầu tiên khỏi các tệp đính kèm nhị phân (kể cả khi `disposition` là `inline` miễn không có `Content-ID` `file.id`), nhưng các phần `text/*` hoặc `message/*` hoặc cấu trúc lồng phức tạp hơn vẫn rơi về tải toàn bộ `source: true` để bảo toàn nội dung.
