/** Texts to start from. Names and addresses in them are made up. */

export type TemplateId = 'severity' | 'exceptions' | 'libraries' | 'zones' | 'windows'

export const TEMPLATE_IDS: readonly TemplateId[] = [
  'severity',
  'exceptions',
  'libraries',
  'zones',
  'windows',
]

const EN: Record<TemplateId, string> = {
  severity: `# Severity rules

Applies to: name the system here.

## Never lower without proof

- Anything that can create or approve a payment
- Sign-in of the customer portal

## Usually lower

- Findings on test hosts that hold no customer data
`,
  exceptions: `# Known exceptions

| What is reported | Where | Why it is accepted | Until |
| --- | --- | --- | --- |
| Self-signed certificate | lab.example.com | Closed test network | 2027-03-31 |
`,
  libraries: `# Internal libraries

## safe-query

- Does: runs database queries with parameters
- Safe against: SQL injection, when the text of the query is fixed
- Not safe when: the name of a table comes from a request
`,
  zones: `# Network zones

| Zone | Addresses | Reachable from | Holds |
| --- | --- | --- | --- |
| Public | 203.0.113.0/24 | The internet | Web servers |
| Data | 10.0.20.0/24 | Application servers only | Databases |
`,
  windows: `# Patch windows

| System | When | Who agrees |
| --- | --- | --- |
| Customer portal | Tuesday 22:00 to 24:00 | Portal team |

## Outside the window

- Critical and exploited: ask the on-call lead, the same day
`,
}

const VI: Record<TemplateId, string> = {
  severity: `# Quy tắc mức độ

Áp dụng cho: ghi tên hệ thống ở đây.

## Không hạ nhẹ khi chưa có bằng chứng

- Mọi thứ tạo hoặc duyệt được một giao dịch
- Đăng nhập của cổng khách hàng

## Thường nhẹ hơn

- Lỗi trên máy thử không có dữ liệu khách hàng
`,
  exceptions: `# Ngoại lệ đã biết

| Lỗi được báo | Ở đâu | Vì sao chấp nhận | Đến khi nào |
| --- | --- | --- | --- |
| Chứng chỉ tự ký | lab.example.com | Mạng thử, không nối ra ngoài | 31/03/2027 |
`,
  libraries: `# Thư viện nội bộ

## safe-query

- Việc làm: chạy câu truy vấn với tham số
- An toàn trước: SQL injection, khi câu truy vấn viết cố định
- Không an toàn khi: tên bảng lấy từ yêu cầu gửi lên
`,
  zones: `# Vùng mạng

| Vùng | Địa chỉ | Vào được từ | Có gì |
| --- | --- | --- | --- |
| Công khai | 203.0.113.0/24 | Internet | Máy chủ web |
| Dữ liệu | 10.0.20.0/24 | Chỉ máy chủ ứng dụng | Cơ sở dữ liệu |
`,
  windows: `# Lịch vá

| Hệ thống | Khi nào | Ai đồng ý |
| --- | --- | --- |
| Cổng khách hàng | Thứ Ba 22:00 đến 24:00 | Nhóm cổng khách hàng |

## Ngoài lịch

- Nghiêm trọng và đang bị khai thác: hỏi trưởng ca trực, trong ngày
`,
}

export const templateText = (id: TemplateId, locale: string): string =>
  (locale.startsWith('vi') ? VI : EN)[id]
